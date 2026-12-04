//! Calls every function `ccsds-ffi` exports, so that the panic-freedom link check covers the
//! C ABI (VER-010, M2 plan D16). Each call's status is checked on the target. Inputs pass
//! through `black_box`, so every path of each function stays reachable. The vector cases run
//! through the Rust API (`vectors.rs`); the C ABI's own vector run is the `ccsds-ffi`
//! integration test on the host, so one call per function suffices here.

use core::hint::black_box as bb;
use core::ptr::null;

use ccsds_ffi::aos::{
    CCSDS_AOS_CONTENT_BPDU, CCSDS_AOS_CONTENT_MPDU, CCSDS_AOS_EDITION_ISSUE5, CCSDS_AOS_OID_VCID,
    CCSDS_AOS_POINTER_NONE, CCSDS_AOS_POINTER_STARTS_AT, CCSDS_AOS_POINTER_VALID_BITS,
    CCSDS_AOS_TABLE_WORDS, ccsds_aos_bpdu_decode, ccsds_aos_config_check, ccsds_aos_config_t,
    ccsds_aos_content_t, ccsds_aos_corrected_header_t, ccsds_aos_decode, ccsds_aos_encode,
    ccsds_aos_encode_oid, ccsds_aos_fhec_decode, ccsds_aos_fhec_encode, ccsds_aos_fields_t,
    ccsds_aos_frame_t, ccsds_aos_header_decode, ccsds_aos_header_t, ccsds_aos_mc_config_t,
    ccsds_aos_mpdu_decode, ccsds_aos_pdu_t, ccsds_aos_peek_length, ccsds_aos_table_deinit,
    ccsds_aos_table_init, ccsds_aos_table_t, ccsds_aos_validate, ccsds_aos_vc_config_t,
};
use ccsds_ffi::crc::ccsds_crc16;
use ccsds_ffi::epp::{
    CCSDS_EPP_HEADER_AUTO, ccsds_epp_check, ccsds_epp_config_check, ccsds_epp_config_t,
    ccsds_epp_decode, ccsds_epp_encode, ccsds_epp_fields_t, ccsds_epp_header_encode,
    ccsds_epp_idle, ccsds_epp_idle_header, ccsds_epp_packet_t, ccsds_epp_peek_length,
    ccsds_epp_validate,
};
use ccsds_ffi::error::{
    CCSDS_ERR_BUFFER_TOO_SMALL, CCSDS_ERR_INCOMPLETE, CCSDS_ERR_INVALID_CONFIG,
    CCSDS_ERR_INVALID_FIELD, CCSDS_ERR_INVALID_HANDLE, CCSDS_ERR_UNKNOWN_CHANNEL, CCSDS_OK,
};
use ccsds_ffi::farm1::{
    CCSDS_FARM1_ACTION_DELIVER, CCSDS_FARM1_INPUT_BUFFER_RELEASED, CCSDS_FARM1_INPUT_FRAME,
    CCSDS_FARM1_WORDS, ccsds_farm1_actions_t, ccsds_farm1_config_t, ccsds_farm1_deinit,
    ccsds_farm1_init, ccsds_farm1_input_t, ccsds_farm1_status, ccsds_farm1_status_t,
    ccsds_farm1_step, ccsds_farm1_t,
};
use ccsds_ffi::fop1::{
    CCSDS_FOP1_ACTION_TRANSMIT, CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK,
    CCSDS_FOP1_FRAME_AD, CCSDS_FOP1_INPUT_DIRECTIVE, CCSDS_FOP1_INPUT_REQUEST_AD,
    CCSDS_FOP1_INPUT_TIMEOUT, CCSDS_FOP1_INPUT_TRANSMIT_DONE, CCSDS_FOP1_PROTOCOL_TC,
    CCSDS_FOP1_PROTOCOL_USLP, CCSDS_FOP1_TIMEOUT_TT0, CCSDS_FOP1_WORDS, ccsds_fop1_actions_t,
    ccsds_fop1_config_t, ccsds_fop1_deinit, ccsds_fop1_init, ccsds_fop1_input_t,
    ccsds_fop1_next_deadline, ccsds_fop1_status, ccsds_fop1_status_t, ccsds_fop1_step,
    ccsds_fop1_t,
};
use ccsds_ffi::link::access::{
    CCSDS_ACCESS_GENERATOR_INPUT_RELEASE, CCSDS_ACCESS_GENERATOR_INPUT_SUBMIT_SDU,
    CCSDS_ACCESS_GENERATOR_WORDS, ccsds_access_generator_actions_t,
    ccsds_access_generator_config_t, ccsds_access_generator_deinit, ccsds_access_generator_init,
    ccsds_access_generator_input_t, ccsds_access_generator_status, ccsds_access_generator_status_t,
    ccsds_access_generator_step, ccsds_access_generator_t,
};
use ccsds_ffi::link::bitstream::{
    CCSDS_BITSTREAM_GENERATOR_INPUT_RELEASE, CCSDS_BITSTREAM_GENERATOR_INPUT_SUBMIT_BITS,
    CCSDS_BITSTREAM_GENERATOR_WORDS, ccsds_bitstream_generator_actions_t,
    ccsds_bitstream_generator_config_t, ccsds_bitstream_generator_deinit,
    ccsds_bitstream_generator_init, ccsds_bitstream_generator_input_t,
    ccsds_bitstream_generator_status, ccsds_bitstream_generator_status_t,
    ccsds_bitstream_generator_step, ccsds_bitstream_generator_t,
};
use ccsds_ffi::link::cltu::{
    CCSDS_CLTU_PACKER_INPUT_ADD_FRAME, CCSDS_CLTU_PACKER_INPUT_FLUSH, CCSDS_CLTU_PACKER_WORDS,
    ccsds_cltu_packer_actions_t, ccsds_cltu_packer_config_t, ccsds_cltu_packer_deinit,
    ccsds_cltu_packer_init, ccsds_cltu_packer_input_t, ccsds_cltu_packer_status,
    ccsds_cltu_packer_status_t, ccsds_cltu_packer_step, ccsds_cltu_packer_t,
};
use ccsds_ffi::link::common::CCSDS_LINK_CONTENT_PACKETS;
use ccsds_ffi::link::common::{CCSDS_MAP_SERVICE_ANY, CCSDS_MAP_SERVICE_SDU};
use ccsds_ffi::link::extractor::{
    CCSDS_PACKET_EXTRACTOR_INPUT_DATA_FIELD, CCSDS_PACKET_EXTRACTOR_WORDS,
    ccsds_packet_extractor_actions_t, ccsds_packet_extractor_config_t,
    ccsds_packet_extractor_deinit, ccsds_packet_extractor_init, ccsds_packet_extractor_input_t,
    ccsds_packet_extractor_status, ccsds_packet_extractor_status_t, ccsds_packet_extractor_step,
    ccsds_packet_extractor_t,
};
use ccsds_ffi::link::generator::{
    CCSDS_PACKET_GENERATOR_INPUT_RELEASE, CCSDS_PACKET_GENERATOR_INPUT_SUBMIT_PACKET,
    CCSDS_PACKET_GENERATOR_WORDS, ccsds_packet_generator_actions_t,
    ccsds_packet_generator_config_t, ccsds_packet_generator_deinit, ccsds_packet_generator_init,
    ccsds_packet_generator_input_t, ccsds_packet_generator_next_deadline,
    ccsds_packet_generator_status, ccsds_packet_generator_status_t, ccsds_packet_generator_step,
    ccsds_packet_generator_t,
};
use ccsds_ffi::link::mux::{
    CCSDS_CHANNEL_MUX_INPUT_OFFER, CCSDS_CHANNEL_MUX_INPUT_OPPORTUNITY, CCSDS_CHANNEL_MUX_WORDS,
    ccsds_channel_mux_actions_t, ccsds_channel_mux_config_t, ccsds_channel_mux_deinit,
    ccsds_channel_mux_init, ccsds_channel_mux_input_t, ccsds_channel_mux_status,
    ccsds_channel_mux_status_t, ccsds_channel_mux_step, ccsds_channel_mux_t,
    ccsds_channel_mux_vc_t,
};
use ccsds_ffi::link::reassembler::{
    CCSDS_MAP_REASSEMBLER_INPUT_FDU, CCSDS_MAP_REASSEMBLER_WORDS, ccsds_map_reassembler_actions_t,
    ccsds_map_reassembler_config_t, ccsds_map_reassembler_deinit, ccsds_map_reassembler_init,
    ccsds_map_reassembler_input_t, ccsds_map_reassembler_map_t, ccsds_map_reassembler_status,
    ccsds_map_reassembler_status_t, ccsds_map_reassembler_step, ccsds_map_reassembler_t,
};
use ccsds_ffi::link::receiver::{
    CCSDS_FRAME_RECEIVER_INPUT_FRAME, CCSDS_FRAME_RECEIVER_INPUT_FRAME_LOSS,
    CCSDS_FRAME_RECEIVER_WORDS, ccsds_frame_receiver_actions_t, ccsds_frame_receiver_config_t,
    ccsds_frame_receiver_deinit, ccsds_frame_receiver_init, ccsds_frame_receiver_input_t,
    ccsds_frame_receiver_status, ccsds_frame_receiver_status_t, ccsds_frame_receiver_step,
    ccsds_frame_receiver_t, ccsds_frame_receiver_vc_t,
};
use ccsds_ffi::link::segmenter::{
    CCSDS_MAP_SEGMENTER_INPUT_NEXT_FDU, CCSDS_MAP_SEGMENTER_INPUT_SUBMIT_SDU,
    CCSDS_MAP_SEGMENTER_WORDS, ccsds_map_segmenter_actions_t, ccsds_map_segmenter_config_t,
    ccsds_map_segmenter_deinit, ccsds_map_segmenter_init, ccsds_map_segmenter_input_t,
    ccsds_map_segmenter_map_t, ccsds_map_segmenter_next_deadline, ccsds_map_segmenter_status,
    ccsds_map_segmenter_status_t, ccsds_map_segmenter_step, ccsds_map_segmenter_t,
};
use ccsds_ffi::link::{
    CCSDS_LINK_IDLE_PACKET_ENCAPSULATION, CCSDS_LINK_IDLE_POLICY_OID, CCSDS_LINK_PROTOCOL_AOS,
    CCSDS_LINK_PROTOCOL_TC, CCSDS_LINK_PROTOCOL_TM, CCSDS_LINK_QOS_SEQUENCE_CONTROLLED,
    ccsds_link_channel_t,
};
use ccsds_ffi::ocf::{CCSDS_OCF_CLCW, CCSDS_OCF_SDLS_FSR, ccsds_ocf_check, ccsds_ocf_classify};
use ccsds_ffi::oid::{
    CCSDS_OID_FIBONACCI, CCSDS_OID_GALOIS, CCSDS_OID_GENERATOR_WORDS, ccsds_oid_generator_deinit,
    ccsds_oid_generator_fill, ccsds_oid_generator_init, ccsds_oid_generator_t,
};
use ccsds_ffi::spp::{
    CCSDS_SPP_MAX_PACKET_LEN, CCSDS_SPP_SECONDARY_ABSENT, CCSDS_SPP_SECONDARY_OPAQUE,
    CCSDS_SPP_SEQ_UNSEGMENTED, CCSDS_SPP_TELEMETRY, ccsds_spp_config_check, ccsds_spp_config_t,
    ccsds_spp_decode, ccsds_spp_encode, ccsds_spp_fields_t, ccsds_spp_idle,
    ccsds_spp_octet_string_encode, ccsds_spp_packet_t, ccsds_spp_peek_length,
    ccsds_spp_secondary_layout_t, ccsds_spp_sequence_count_next, ccsds_spp_split,
    ccsds_spp_split_t,
};
use ccsds_ffi::spp_state::{
    CCSDS_SPP_REASSEMBLER_WORDS, CCSDS_SPP_SEGMENTER_WORDS, CCSDS_SPP_TRACKER_WORDS,
    ccsds_spp_reassembler_deinit, ccsds_spp_reassembler_init, ccsds_spp_reassembler_is_assembling,
    ccsds_spp_reassembler_push, ccsds_spp_reassembler_reset, ccsds_spp_reassembler_t,
    ccsds_spp_reassembly_t, ccsds_spp_segmenter_config_t, ccsds_spp_segmenter_deinit,
    ccsds_spp_segmenter_init, ccsds_spp_segmenter_next, ccsds_spp_segmenter_remaining,
    ccsds_spp_segmenter_t, ccsds_spp_tracked_t, ccsds_spp_tracker_config_t,
    ccsds_spp_tracker_deinit, ccsds_spp_tracker_forget, ccsds_spp_tracker_init,
    ccsds_spp_tracker_last, ccsds_spp_tracker_len, ccsds_spp_tracker_t, ccsds_spp_tracker_track,
};
use ccsds_ffi::sync::{
    CCSDS_SYNC_RANDOMIZER_255, CCSDS_SYNC_RANDOMIZER_131071, CCSDS_SYNC_SEARCH_INPUT_CHUNK,
    CCSDS_SYNC_SEARCH_INPUT_RECONFIGURE, CCSDS_SYNC_SEARCH_INPUT_RESET,
    CCSDS_SYNC_SEARCH_MAX_ACTIONS, CCSDS_SYNC_SEARCH_STATE_COLLECTING,
    CCSDS_SYNC_SEARCH_STATE_SEARCHING, CCSDS_SYNC_SEARCH_WORDS, ccsds_sync_attach,
    ccsds_sync_randomize, ccsds_sync_search_action_t, ccsds_sync_search_actions_t,
    ccsds_sync_search_config_t, ccsds_sync_search_deinit, ccsds_sync_search_init,
    ccsds_sync_search_input_t, ccsds_sync_search_status, ccsds_sync_search_status_t,
    ccsds_sync_search_step, ccsds_sync_search_t,
};
use ccsds_ffi::time::{
    CCSDS_TIME_ASCII, CCSDS_TIME_CCS, CCSDS_TIME_CDS, CCSDS_TIME_CUC, ccsds_time_ascii_encoded_len,
    ccsds_time_ascii_format, ccsds_time_ascii_options_t, ccsds_time_ascii_parse,
    ccsds_time_ascii_subset_parse, ccsds_time_ascii_subset_t, ccsds_time_ascii_t,
    ccsds_time_convert, ccsds_time_convert_config_t, ccsds_time_cuc_from_ns, ccsds_time_cuc_to_ns,
    ccsds_time_decode, ccsds_time_decode_implicit, ccsds_time_decoded_t, ccsds_time_encode,
    ccsds_time_format_pfield, ccsds_time_format_t, ccsds_time_format_t_len, ccsds_time_instant_t,
    ccsds_time_pfield_parse, ccsds_time_pfield_t, ccsds_time_value_t,
};
use ccsds_ffi::tm::{
    CCSDS_TM_CONTENT_PACKETS, CCSDS_TM_CONTENT_VCA_SDU, CCSDS_TM_POINTER_STARTS_AT,
    CCSDS_TM_TABLE_WORDS, ccsds_tm_config_check, ccsds_tm_config_t, ccsds_tm_content_t,
    ccsds_tm_decode, ccsds_tm_decode_unchecked, ccsds_tm_decode_unchecked_with,
    ccsds_tm_decode_with, ccsds_tm_encode, ccsds_tm_encode_oid, ccsds_tm_fields_t,
    ccsds_tm_frame_t, ccsds_tm_header_decode, ccsds_tm_header_t, ccsds_tm_mc_config_t,
    ccsds_tm_peek_length, ccsds_tm_table_deinit, ccsds_tm_table_init, ccsds_tm_table_t,
    ccsds_tm_validate, ccsds_tm_vc_config_t,
};
use ccsds_ffi::{CCSDS_ABI_VERSION, ccsds_abi_version, ccsds_error_detail_t};
// ---- USLP (M2 WP-5 module 9)
use ccsds_ffi::uslp::{
    CCSDS_USLP_FRAME_FIXED, CCSDS_USLP_FRAME_VARIABLE, CCSDS_USLP_KIND_EXPEDITED,
    CCSDS_USLP_OID_VCID, CCSDS_USLP_RULE_NO_SEGMENTATION, CCSDS_USLP_RULE_OCTET_STREAM,
    CCSDS_USLP_STREAM_ACCEPTED, CCSDS_USLP_TABLE_WORDS, CCSDS_USLP_UPID_OCTET_STREAM,
    ccsds_uslp_channel_t, ccsds_uslp_config_check, ccsds_uslp_config_t, ccsds_uslp_content_t,
    ccsds_uslp_decode, ccsds_uslp_encode, ccsds_uslp_encode_oid, ccsds_uslp_encode_truncated,
    ccsds_uslp_fields_t, ccsds_uslp_frame_t, ccsds_uslp_map_config_t, ccsds_uslp_peek_length,
    ccsds_uslp_stream_item_t, ccsds_uslp_stream_next, ccsds_uslp_table_deinit,
    ccsds_uslp_table_init, ccsds_uslp_table_t, ccsds_uslp_tfdf_t, ccsds_uslp_vc_config_t,
};
// ---- end USLP
use ccsds_ffi::{CCSDS_MODE_LENIENT, CCSDS_MODE_STRICT};

use crate::exercise::Tally;

/// A detail to pass to every call.
fn detail() -> ccsds_error_detail_t {
    ccsds_error_detail_t::default()
}

const PACKET: [u8; 10] = [0x18, 0x23, 0xC0, 0x07, 0x00, 0x03, 0xA0, 0xB0, 0xB1, 0xEE];

const fn spp_cfg() -> ccsds_spp_config_t {
    ccsds_spp_config_t {
        max_packet_len: CCSDS_SPP_MAX_PACKET_LEN,
    }
}

const fn spp_fields() -> ccsds_spp_fields_t {
    ccsds_spp_fields_t {
        packet_type: CCSDS_SPP_TELEMETRY,
        sequence_flags: CCSDS_SPP_SEQ_UNSEGMENTED,
        apid: bb(0x023),
        sequence_count: bb(7),
    }
}

fn format(code: u32) -> ccsds_time_format_t {
    ccsds_time_format_t {
        code,
        coarse_octets: bb(2),
        fine_octets: bb(1),
        ..ccsds_time_format_t::default()
    }
}

fn absent_layout() -> ccsds_spp_secondary_layout_t {
    ccsds_spp_secondary_layout_t {
        kind: CCSDS_SPP_SECONDARY_ABSENT,
        time_format: format(CCSDS_TIME_CUC),
        ..ccsds_spp_secondary_layout_t::default()
    }
}

#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
fn spp(t: &mut Tally) {
    let (cfg, fields, mut det) = (spp_cfg(), spp_fields(), detail());
    let packet = bb(PACKET);
    let mut view = ccsds_spp_packet_t::default();
    let mut out = [0_u8; 32];
    let (mut written, mut next) = (0_usize, 0_u16);
    // SAFETY: every pointer is to a live local; lengths are those of the buffers.
    unsafe {
        t.check(
            ccsds_spp_decode(
                packet.as_ptr(),
                bb(10),
                bb(CCSDS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK
                && view.data.len == 4,
        );
        t.check(
            ccsds_spp_peek_length(packet.as_ptr(), bb(3), &raw mut written, &raw mut det)
                == CCSDS_ERR_INCOMPLETE
                && det.needed == 6,
        );
        t.check(
            ccsds_spp_encode(
                &raw const cfg,
                &raw const fields,
                null(),
                0,
                packet.as_ptr(),
                bb(4),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == CCSDS_OK
                && written == 10,
        );
        t.check(
            ccsds_spp_idle(
                &raw const cfg,
                bb(9),
                bb(1),
                packet.as_ptr(),
                bb(2),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_spp_octet_string_encode(
                &raw const cfg,
                bb(CCSDS_SPP_TELEMETRY),
                bb(5),
                bb(16_383),
                bb(0),
                packet.as_ptr(),
                bb(3),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut next,
                &raw mut det,
            ) == CCSDS_OK
                && next == 0,
        );
        t.check(
            ccsds_spp_sequence_count_next(bb(16_383), &raw mut next, &raw mut det) == CCSDS_OK
                && next == 0,
        );
        t.check(ccsds_spp_config_check(&raw const cfg, &raw mut det) == CCSDS_OK);
        // The packet has a secondary header (flag 1): one opaque octet.
        let layout = ccsds_spp_secondary_layout_t {
            kind: CCSDS_SPP_SECONDARY_OPAQUE,
            opaque_len: bb(1),
            ..absent_layout()
        };
        let mut split = ccsds_spp_split_t::default();
        t.check(
            ccsds_spp_split(
                packet.as_ptr(),
                bb(10),
                bb(CCSDS_MODE_LENIENT),
                &raw const layout,
                &raw mut split,
                &raw mut det,
            ) == CCSDS_OK
                && split.user_data.len == 3
                && split.user_data.offset == 7,
        );
    }
}

/// Storage for one OID generator, as a C caller declares it (CABI-031).
const fn oid_storage() -> ccsds_oid_generator_t {
    ccsds_oid_generator_t {
        words: [0; CCSDS_OID_GENERATOR_WORDS],
    }
}

#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers and storage"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn spp_state(t: &mut Tally) {
    let mut det = detail();
    let mut tracker_storage = ccsds_spp_tracker_t {
        words: [0; CCSDS_SPP_TRACKER_WORDS],
    };
    let h = &raw mut tracker_storage;
    let cfg = ccsds_spp_tracker_config_t { capacity: bb(2) };
    let mut tracked = ccsds_spp_tracked_t::default();
    let (mut flag, mut count, mut len) = (false, 0_u16, 0_usize);
    // SAFETY: the storage is a live local of the published type, and the handle is a pointer
    // to it; every other pointer is to a live local.
    unsafe {
        t.check(ccsds_spp_tracker_init(h, &raw const cfg, &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_spp_tracker_track(h, bb(5), bb(1), &raw mut tracked, &raw mut det) == CCSDS_OK,
        );
        t.check(
            ccsds_spp_tracker_track(h, bb(5), bb(4), &raw mut tracked, &raw mut det) == CCSDS_OK
                && tracked.missing == 2,
        );
        t.check(
            ccsds_spp_tracker_last(h, bb(5), &raw mut flag, &raw mut count, &raw mut det)
                == CCSDS_OK
                && flag
                && count == 4,
        );
        t.check(ccsds_spp_tracker_len(h, &raw mut len, &raw mut det) == CCSDS_OK && len == 1);
        t.check(
            ccsds_spp_tracker_forget(h, bb(5), &raw mut flag, &raw mut det) == CCSDS_OK && flag,
        );
        ccsds_spp_tracker_deinit(h);
        t.check(ccsds_spp_tracker_len(h, &raw mut len, &raw mut det) == CCSDS_ERR_INVALID_HANDLE);
    }
    let spp = spp_cfg();
    let seg_cfg = ccsds_spp_segmenter_config_t {
        packet_type: CCSDS_SPP_TELEMETRY,
        apid: bb(9),
        max_user_len: bb(2),
    };
    let sdu = bb([1_u8, 2, 3]);
    let mut seg_storage = ccsds_spp_segmenter_t {
        words: [0; CCSDS_SPP_SEGMENTER_WORDS],
    };
    let seg = &raw mut seg_storage;
    let mut ra_storage = ccsds_spp_reassembler_t {
        words: [0; CCSDS_SPP_REASSEMBLER_WORDS],
    };
    let ra = &raw mut ra_storage;
    let layout = absent_layout();
    let mut buf = [0_u8; 8];
    let mut out = [0_u8; 16];
    let mut outcome = ccsds_spp_reassembly_t::default();
    let (mut written, mut next, mut remaining) = (0_usize, 0_u16, 0_usize);
    // SAFETY: as above.
    unsafe {
        t.check(
            ccsds_spp_segmenter_init(
                seg,
                &raw const spp,
                &raw const seg_cfg,
                sdu.as_ptr(),
                bb(3),
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(ccsds_spp_reassembler_init(ra, bb(9), &raw mut det) == CCSDS_OK);
        for _ in 0..2 {
            t.check(
                ccsds_spp_segmenter_next(
                    seg,
                    sdu.as_ptr(),
                    bb(3),
                    next,
                    null(),
                    0,
                    out.as_mut_ptr(),
                    out.len(),
                    &raw mut written,
                    &raw mut next,
                    &raw mut det,
                ) == CCSDS_OK,
            );
            t.check(
                ccsds_spp_reassembler_push(
                    ra,
                    out.as_ptr(),
                    written,
                    bb(CCSDS_MODE_STRICT),
                    &raw const layout,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &raw mut outcome,
                    &raw mut det,
                ) == CCSDS_OK,
            );
        }
        t.check(outcome.sdu_len == 3 && buf.get(..3) == Some(&[1, 2, 3][..]));
        t.check(
            ccsds_spp_segmenter_remaining(seg, &raw mut remaining, &raw mut det) == CCSDS_OK
                && remaining == 0,
        );
        t.check(
            ccsds_spp_reassembler_is_assembling(ra, &raw mut flag, &raw mut det) == CCSDS_OK
                && !flag,
        );
        t.check(ccsds_spp_reassembler_reset(ra, &raw mut det) == CCSDS_OK);
        ccsds_spp_segmenter_deinit(seg);
        ccsds_spp_reassembler_deinit(ra);
        t.check(ccsds_spp_reassembler_reset(ra, &raw mut det) == CCSDS_ERR_INVALID_HANDLE);
    }
}

#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn time(t: &mut Tally) {
    let mut det = detail();
    let cuc = bb([0x15_u8, 0x01, 0x02, 0x80]);
    let mut decoded = ccsds_time_decoded_t::default();
    let mut out = [0_u8; 40];
    let mut written = 0_usize;
    let cuc_format = format(CCSDS_TIME_CUC);
    let options = ccsds_time_ascii_options_t {
        max_fraction_digits: bb(12),
    };
    let text = bb(*b"2021-05-01T17:20:43.5Z");
    // SAFETY: every pointer is to a live local; lengths are those of the buffers.
    unsafe {
        t.check(
            ccsds_time_decode(
                cuc.as_ptr(),
                bb(4),
                bb(CCSDS_MODE_STRICT),
                &raw mut decoded,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(decoded.value.coarse == 0x0102 && decoded.len == 4);
        t.check(
            ccsds_time_decode_implicit(
                cuc.as_ptr().add(1),
                bb(3),
                &raw const cuc_format,
                bb(CCSDS_MODE_STRICT),
                &raw mut decoded,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_time_encode(
                &raw const decoded.format,
                &raw const decoded.value,
                bb(1),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == CCSDS_OK
                && out.get(..4) == Some(&cuc[..]),
        );
        let mut pfield = ccsds_time_pfield_t::default();
        t.check(
            ccsds_time_pfield_parse(cuc.as_ptr(), bb(4), &raw mut pfield, &raw mut det) == CCSDS_OK
                && pfield.len == 1,
        );
        t.check(
            ccsds_time_format_pfield(
                &raw const cuc_format,
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == CCSDS_OK
                && written == 1,
        );
        t.check(
            ccsds_time_format_t_len(&raw const cuc_format, &raw mut written, &raw mut det)
                == CCSDS_OK
                && written == 3,
        );
        let (mut seconds, mut nanos) = (0_u64, 0_u32);
        t.check(
            ccsds_time_cuc_to_ns(
                &raw const decoded.value,
                &raw mut seconds,
                &raw mut nanos,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(seconds == 0x0102 && nanos == 500_000_000);
        let mut value = ccsds_time_value_t::default();
        t.check(
            ccsds_time_cuc_from_ns(
                &raw const cuc_format,
                bb(3),
                bb(500_000_000),
                &raw mut value,
                &raw mut det,
            ) == CCSDS_OK
                && value.fine[0] == 0x80,
        );
        let mut ascii = ccsds_time_ascii_t::default();
        t.check(
            ccsds_time_ascii_parse(
                text.as_ptr(),
                text.len(),
                &raw const options,
                &raw mut ascii,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_time_ascii_format(
                &raw const ascii,
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(out.get(..written) == Some(&text[..]));
        t.check(
            ccsds_time_ascii_encoded_len(&raw const ascii, &raw mut written, &raw mut det)
                == CCSDS_OK
                && written == text.len(),
        );
        let mut subset = ccsds_time_ascii_subset_t::default();
        t.check(
            ccsds_time_ascii_subset_parse(
                text.as_ptr(),
                bb(10),
                &raw const options,
                &raw mut subset,
                &raw mut det,
            ) == CCSDS_OK,
        );
        let from = ccsds_time_instant_t {
            format: format(CCSDS_TIME_ASCII),
            ascii,
            ..ccsds_time_instant_t::default()
        };
        let cfg = ccsds_time_convert_config_t {
            to: ccsds_time_format_t {
                subms: bb(1),
                ..format(CCSDS_TIME_CDS)
            },
            ..ccsds_time_convert_config_t::default()
        };
        let mut converted = ccsds_time_instant_t::default();
        t.check(
            ccsds_time_convert(
                &raw const from,
                &raw const cfg,
                &raw mut converted,
                &raw mut det,
            ) == CCSDS_OK,
        );
        let ccs = ccsds_time_convert_config_t {
            to: ccsds_time_format_t {
                subsecond_octets: bb(1),
                ..format(CCSDS_TIME_CCS)
            },
            ..cfg
        };
        t.check(
            ccsds_time_convert(
                &raw const converted,
                &raw const ccs,
                &raw mut converted,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(converted.value.year == 2021 && converted.value.subsecond == 50);
    }
}

#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
fn epp(t: &mut Tally) {
    let mut det = detail();
    let cfg = ccsds_epp_config_t {
        min_data_len: 0,
        max_data_len: bb(64),
        valid_epis: bb(0xFF),
        valid_extended_epis: bb(0xFFFF),
    };
    let fields = ccsds_epp_fields_t {
        epi: bb(2),
        epi_extension: 0,
        user_defined: 0,
    };
    let data = bb([1_u8, 2, 3]);
    let mut out = [0_u8; 16];
    let (mut written, mut total) = (0_usize, 0_u32);
    let mut view = ccsds_epp_packet_t::default();
    // SAFETY: every pointer is to a live local; lengths are those of the buffers.
    unsafe {
        t.check(
            ccsds_epp_encode(
                &raw const cfg,
                &raw const fields,
                bb(CCSDS_EPP_HEADER_AUTO),
                data.as_ptr(),
                bb(3),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == CCSDS_OK
                && written == 5,
        );
        t.check(
            ccsds_epp_decode(
                out.as_ptr(),
                written,
                bb(CCSDS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK
                && view.data.len == 3,
        );
        t.check(
            ccsds_epp_peek_length(out.as_ptr(), bb(2), &raw mut written, &raw mut det) == CCSDS_OK
                && written == 5,
        );
        t.check(
            ccsds_epp_validate(
                out.as_ptr(),
                written,
                bb(CCSDS_MODE_STRICT),
                &raw const cfg,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(ccsds_epp_check(&raw const cfg, bb(2), bb(0), 0, bb(3), &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_epp_header_encode(
                &raw const cfg,
                &raw const fields,
                bb(8),
                bb(3),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut total,
                &raw mut det,
            ) == CCSDS_OK
                && total == 11,
        );
        t.check(
            ccsds_epp_idle(
                bb(4),
                bb(0x55),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_epp_idle_header(
                bb(300),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut total,
                &raw mut det,
            ) == CCSDS_OK
                && written == 4,
        );
        t.check(ccsds_epp_config_check(&raw const cfg, &raw mut det) == CCSDS_OK);
    }
}

/// The C ABI of `ccsds-core`: the CRC-16, the OCF, and the OID generator in caller storage
/// (CMN-001, CMN-010, CMN-020…023; M2 plan D14).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
fn core(t: &mut Tally) {
    let mut det = detail();
    let check_string = bb(*b"123456789");
    let mut crc = 0_u16;
    let ocf = bb([0xC1_u8, 0x23, 0x45, 0x67]);
    let mut report = 0_u32;
    let mut fib_storage = oid_storage();
    let fib = &raw mut fib_storage;
    let mut gal_storage = oid_storage();
    let gal = &raw mut gal_storage;
    let (mut a, mut b) = ([0_u8; 6], [0_u8; 6]);
    // SAFETY: every pointer is to a live local; the handles point to the storage locals.
    unsafe {
        t.check(ccsds_abi_version() == CCSDS_ABI_VERSION);
        t.check(
            ccsds_crc16(check_string.as_ptr(), bb(9), &raw mut crc, &raw mut det) == CCSDS_OK
                && crc == 0x29B1,
        );
        t.check(
            ccsds_ocf_classify(ocf.as_ptr(), bb(4), &raw mut report, &raw mut det) == CCSDS_OK
                && report == CCSDS_OCF_SDLS_FSR,
        );
        t.check(
            ccsds_ocf_check(ocf.as_ptr(), bb(4), bb(CCSDS_OCF_CLCW), &raw mut det)
                == CCSDS_ERR_INVALID_FIELD
                && det.expected == 0
                && det.found == 1,
        );
        t.check(ccsds_oid_generator_init(fib, bb(CCSDS_OID_FIBONACCI), &raw mut det) == CCSDS_OK);
        t.check(ccsds_oid_generator_init(gal, bb(CCSDS_OID_GALOIS), &raw mut det) == CCSDS_OK);
        t.check(ccsds_oid_generator_fill(fib, a.as_mut_ptr(), bb(6), &raw mut det) == CCSDS_OK);
        t.check(ccsds_oid_generator_fill(gal, b.as_mut_ptr(), bb(6), &raw mut det) == CCSDS_OK);
        t.check(a == b && a == [0xFF, 0xFF, 0xFF, 0xFF, 0x6D, 0xB6]);
        ccsds_oid_generator_deinit(fib);
        ccsds_oid_generator_deinit(gal);
        t.check(
            ccsds_oid_generator_fill(fib, a.as_mut_ptr(), bb(6), &raw mut det)
                == CCSDS_ERR_INVALID_HANDLE,
        );
    }
}

// ---------------------------------------------------------------- AOS (WP-4 module 8)

/// A 40-octet AOS master channel with the FHEC, a 4-octet Insert Zone, and an FECF on SCID
/// 0x0AB: VC 0 carries `M_PDUs` with an OCF and SDLS 2/1, VC 1 `B_PDUs` (732.0 §5; M2 plan D14).
const fn aos_channels() -> (ccsds_aos_mc_config_t, [ccsds_aos_vc_config_t; 2]) {
    let mc = ccsds_aos_mc_config_t {
        scid: bb(0x0AB),
        pc: ccsds_aos_config_t {
            fhec: bb(1),
            fecf: bb(1),
            edition: bb(CCSDS_AOS_EDITION_ISSUE5),
            frame_len: bb(40),
            insert_zone_len: bb(4),
        },
    };
    let vc = ccsds_aos_vc_config_t {
        vcid: 0,
        content: bb(CCSDS_AOS_CONTENT_MPDU),
        ocf: bb(1),
        security_header_len: bb(2),
        security_trailer_len: bb(1),
    };
    let bpdu = ccsds_aos_vc_config_t {
        vcid: 1,
        content: bb(CCSDS_AOS_CONTENT_BPDU),
        ocf: 0,
        security_header_len: 0,
        security_trailer_len: 0,
    };
    (mc, [vc, bpdu])
}

/// The C ABI of `ccsds-aos` (AOS-001…AOS-019; M2 plan D14).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn aos(t: &mut Tally) {
    let (mc, vcs) = aos_channels();
    let mut det = detail();
    let fields = ccsds_aos_fields_t {
        vcid: bb(0),
        vc_frame_count: bb(0x12_3456),
        replay_flag: bb(1),
        cycle_use_flag: bb(1),
        cycle: bb(9),
        pointer: bb(CCSDS_AOS_POINTER_STARTS_AT),
        pointer_value: bb(3),
    };
    let (iz, sh, zone, st, ocf) = (
        [0x11_u8; 4],
        [0xA5_u8; 2],
        [0xD0_u8; 17],
        [0x5A_u8; 1],
        [0x01_u8, 0, 0, 0],
    );
    let content = ccsds_aos_content_t {
        insert_zone: iz.as_ptr(),
        insert_zone_len: bb(4),
        security_header: sh.as_ptr(),
        security_header_len: bb(2),
        zone: zone.as_ptr(),
        zone_len: bb(17),
        security_trailer: st.as_ptr(),
        security_trailer_len: bb(1),
        ocf: ocf.as_ptr(),
        ocf_len: bb(4),
    };
    let mut frame = [0_u8; 40];
    let mut two: [u8; 40];
    let mut view = ccsds_aos_frame_t::default();
    let mut header = ccsds_aos_header_t::default();
    let mut corrected = ccsds_aos_corrected_header_t::default();
    let mut pdu = ccsds_aos_pdu_t::default();
    let mut fhec = 0_u16;
    let mut n = 0_usize;
    let mut oid_store = oid_storage();
    let oid = &raw mut oid_store;
    let mut table_store = ccsds_aos_table_t {
        words: [0; CCSDS_AOS_TABLE_WORDS],
    };
    let table = &raw mut table_store;
    // SAFETY: every pointer is to a live local; lengths are those of the buffers; `oid` and
    // `table` point to caller-provided storage.
    unsafe {
        t.check(ccsds_aos_config_check(&raw const mc.pc, &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_aos_table_init(table, &raw const mc, vcs.as_ptr(), bb(2), &raw mut det)
                == CCSDS_OK,
        );
        t.check(
            ccsds_aos_encode(
                table,
                &raw const fields,
                &raw const content,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 40,
        );
        two = frame;
        t.check(
            ccsds_aos_fhec_encode(frame.as_ptr(), bb(6), &raw mut fhec, &raw mut det) == CCSDS_OK
                && fhec.to_be_bytes() == [frame[6], frame[7]],
        );
        two[0] ^= bb(0x10);
        t.check(
            ccsds_aos_fhec_decode(two.as_ptr(), bb(8), &raw mut corrected, &raw mut det)
                == CCSDS_OK
                && corrected.corrected_symbols == 1,
        );
        t.check(
            ccsds_aos_peek_length(
                frame.as_ptr(),
                bb(1),
                &raw const mc.pc,
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 40,
        );
        t.check(
            ccsds_aos_header_decode(
                frame.as_ptr(),
                bb(7),
                &raw const mc.pc,
                &raw mut header,
                &raw mut det,
            ) == CCSDS_ERR_INCOMPLETE
                && det.needed == 8,
        );
        t.check(
            ccsds_aos_header_decode(
                two.as_ptr(),
                bb(8),
                &raw const mc.pc,
                &raw mut header,
                &raw mut det,
            ) == CCSDS_OK
                && header.scid == 0x0AB
                && header.corrected_symbols == 1,
        );
        t.check(
            ccsds_aos_decode(
                two.as_ptr(),
                bb(40),
                table,
                bb(CCSDS_MODE_LENIENT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK
                && view.pdu.pointer == CCSDS_AOS_POINTER_STARTS_AT
                && view.layout.zone.len == 17,
        );
        let mut found = 1_u32;
        t.check(
            ccsds_aos_validate(
                two.as_ptr(),
                bb(40),
                table,
                bb(CCSDS_MODE_LENIENT),
                &raw mut found,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_aos_mpdu_decode(
                frame.as_ptr().wrapping_add(14),
                bb(19),
                bb(CCSDS_AOS_EDITION_ISSUE5),
                bb(CCSDS_MODE_STRICT),
                &raw mut pdu,
                &raw mut det,
            ) == CCSDS_OK
                && pdu.pointer_value == 3,
        );
        t.check(
            ccsds_aos_bpdu_decode(
                [0x00_u8, 0x08, 0xFF, 0x80].as_ptr(),
                bb(4),
                bb(CCSDS_MODE_STRICT),
                &raw mut pdu,
                &raw mut det,
            ) == CCSDS_OK
                && pdu.pointer == CCSDS_AOS_POINTER_VALID_BITS
                && pdu.pointer_value == 9,
        );
        t.check(ccsds_oid_generator_init(oid, bb(CCSDS_OID_GALOIS), &raw mut det) == CCSDS_OK);
        let idle = ccsds_aos_fields_t {
            vcid: bb(CCSDS_AOS_OID_VCID),
            pointer: bb(CCSDS_AOS_POINTER_NONE),
            ..fields
        };
        let idle_content = ccsds_aos_content_t {
            insert_zone: iz.as_ptr(),
            insert_zone_len: bb(4),
            ..ccsds_aos_content_t::default()
        };
        t.check(
            ccsds_aos_encode_oid(
                table,
                &raw const idle,
                &raw const idle_content,
                oid,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 40
                && frame.get(12..16) == Some(&[0xFF; 4][..]),
        );
        ccsds_oid_generator_deinit(oid);
        t.check(ccsds_oid_generator_init(oid, bb(CCSDS_OID_FIBONACCI), &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_aos_encode_oid(
                table,
                &raw const idle,
                &raw const idle_content,
                oid,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 40
                && two.get(12..16) == Some(&[0xFF; 4][..]),
        );
        ccsds_oid_generator_deinit(oid);
        ccsds_aos_table_deinit(table);
    }
}

/// A 32-octet TM master channel with an FECF on SCID 0x0AB: VC 0 carries packets with SDLS 2/1,
/// VC 1 `VCA_SDUs` (132.0 §5; M2 plan D14).
const fn tm_channels() -> (ccsds_tm_mc_config_t, [ccsds_tm_vc_config_t; 2]) {
    let mc = ccsds_tm_mc_config_t {
        scid: bb(0x0AB),
        fsh_len: 0,
        ocf: 0,
        pc: ccsds_tm_config_t {
            fecf: bb(1),
            frame_len: bb(32),
        },
    };
    let vc = ccsds_tm_vc_config_t {
        vcid: 0,
        content: CCSDS_TM_CONTENT_PACKETS,
        fsh_len: 0,
        ocf: 0,
        security_header_len: bb(2),
        security_trailer_len: bb(1),
    };
    let vca = ccsds_tm_vc_config_t {
        vcid: 1,
        content: CCSDS_TM_CONTENT_VCA_SDU,
        security_header_len: 0,
        security_trailer_len: 0,
        ..vc
    };
    (mc, [vc, vca])
}

/// The C ABI of `ccsds-tm` (TM-001…TM-011; M2 plan D14).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn tm(t: &mut Tally) {
    let (mc, vcs) = tm_channels();
    let mut det = detail();
    let fields = ccsds_tm_fields_t {
        vcid: bb(0),
        pointer: CCSDS_TM_POINTER_STARTS_AT,
        packet_offset: bb(3),
        ..ccsds_tm_fields_t::default()
    };
    let (sh, data, st) = ([0xA5_u8; 2], [0xD0_u8; 21], [0x5A_u8; 1]);
    let content = ccsds_tm_content_t {
        security_header: sh.as_ptr(),
        security_header_len: bb(2),
        data: data.as_ptr(),
        data_len: bb(21),
        security_trailer: st.as_ptr(),
        security_trailer_len: bb(1),
        ..ccsds_tm_content_t::default()
    };
    let mut frame = [0_u8; 32];
    let mut two = [0_u8; 32];
    let mut view = ccsds_tm_frame_t::default();
    let mut header = ccsds_tm_header_t::default();
    let mut n = 0_usize;
    let mut oid_store = oid_storage();
    let oid = &raw mut oid_store;
    let mut table_store = ccsds_tm_table_t {
        words: [0; CCSDS_TM_TABLE_WORDS],
    };
    let table = &raw mut table_store;
    // SAFETY: every pointer is to a live local; lengths are those of the buffers; `oid` and
    // `table` point to caller-provided storage.
    unsafe {
        t.check(ccsds_tm_config_check(&raw const mc.pc, &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_tm_table_init(table, &raw const mc, vcs.as_ptr(), bb(2), &raw mut det)
                == CCSDS_OK,
        );
        t.check(
            ccsds_tm_encode(
                table,
                &raw const fields,
                &raw const content,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 32,
        );
        t.check(
            ccsds_tm_peek_length(
                frame.as_ptr(),
                bb(1),
                &raw const mc.pc,
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 32,
        );
        t.check(
            ccsds_tm_header_decode(frame.as_ptr(), bb(5), &raw mut header, &raw mut det)
                == CCSDS_ERR_INCOMPLETE
                && det.needed == 6,
        );
        t.check(
            ccsds_tm_header_decode(frame.as_ptr(), bb(6), &raw mut header, &raw mut det)
                == CCSDS_OK
                && header.scid == 0x0AB,
        );
        t.check(
            ccsds_tm_decode(
                frame.as_ptr(),
                bb(32),
                &raw const mc.pc,
                bb(CCSDS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK
                && view.layout.data.len == 24,
        );
        t.check(
            ccsds_tm_decode_with(
                frame.as_ptr(),
                bb(32),
                table,
                bb(CCSDS_MODE_LENIENT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK
                && view.layout.data.len == 21
                && view.pointer == CCSDS_TM_POINTER_STARTS_AT,
        );
        frame[10] ^= bb(1);
        t.check(
            ccsds_tm_decode_unchecked(
                frame.as_ptr(),
                bb(32),
                &raw const mc.pc,
                bb(CCSDS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_tm_decode_unchecked_with(
                frame.as_ptr(),
                bb(32),
                table,
                bb(CCSDS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK
                && view.has_fecf,
        );
        frame[10] ^= bb(1);
        let mut found = 0_u32;
        t.check(
            ccsds_tm_validate(
                frame.as_ptr(),
                bb(32),
                table,
                bb(CCSDS_MODE_STRICT),
                &raw mut found,
                &raw mut det,
            ) == CCSDS_OK,
        );
        ccsds_tm_table_deinit(table);
        // An OID frame needs a VC without SDLS (132.0 §6.4.6.2): VC 2 has none.
        let oid_vcs = [
            vcs[0],
            vcs[1],
            ccsds_tm_vc_config_t {
                vcid: 2,
                security_header_len: 0,
                security_trailer_len: 0,
                ..vcs[0]
            },
        ];
        t.check(
            ccsds_tm_table_init(table, &raw const mc, oid_vcs.as_ptr(), bb(3), &raw mut det)
                == CCSDS_OK,
        );
        t.check(ccsds_oid_generator_init(oid, bb(CCSDS_OID_FIBONACCI), &raw mut det) == CCSDS_OK);
        let idle_content = ccsds_tm_content_t::default();
        t.check(
            ccsds_tm_encode_oid(
                table,
                bb(2),
                bb(0),
                bb(0),
                &raw const idle_content,
                oid,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 32
                && frame.get(6..10) == Some(&[0xFF; 4][..]),
        );
        ccsds_oid_generator_deinit(oid);
        t.check(ccsds_oid_generator_init(oid, bb(CCSDS_OID_GALOIS), &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_tm_encode_oid(
                table,
                bb(2),
                bb(0),
                bb(0),
                &raw const idle_content,
                oid,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 32
                && two.get(6..10) == Some(&[0xFF; 4][..]),
        );
        ccsds_oid_generator_deinit(oid);
        ccsds_tm_table_deinit(table);
    }
}

// ---------------------------------------------------------------- TC (M2 WP-3 module 8)

/// A TC master channel of SCID 0x155 with frames of at most 64 octets and an FECF: VC 1 without
/// SDLS, VC 2 with Segment Headers, whose MAP 9 has SDLS 3/1 (232.0 §5; M2 plan D14).
const fn tc_channels() -> (
    ccsds_ffi::tc::ccsds_tc_mc_config_t,
    [ccsds_ffi::tc::ccsds_tc_vc_config_t; 2],
    [ccsds_ffi::tc::ccsds_tc_map_config_t; 1],
) {
    use ccsds_ffi::tc::{
        ccsds_tc_config_t, ccsds_tc_map_config_t, ccsds_tc_mc_config_t, ccsds_tc_vc_config_t,
    };
    let mc = ccsds_tc_mc_config_t {
        scid: bb(0x155),
        pc: ccsds_tc_config_t {
            fecf: bb(1),
            max_frame_len: bb(64),
        },
    };
    let plain = ccsds_tc_vc_config_t {
        vcid: bb(1),
        segment_header: 0,
        security_header_len: 0,
        security_trailer_len: 0,
        max_frame_len: bb(64),
    };
    let segmented = ccsds_tc_vc_config_t {
        vcid: bb(2),
        segment_header: bb(1),
        ..plain
    };
    let map = ccsds_tc_map_config_t {
        vcid: bb(2),
        map_id: bb(9),
        security_header_len: bb(3),
        security_trailer_len: bb(1),
    };
    (mc, [plain, segmented], [map])
}

/// The C ABI of `ccsds-tc` and the CLCW (TC-001…TC-031; M2 plan D14).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn tc(t: &mut Tally) {
    use ccsds_ffi::error::CCSDS_ERR_RESERVED_VALUE;
    use ccsds_ffi::tc::{
        CCSDS_TC_CONTROL_SET_VR, CCSDS_TC_DISCARD_FECF_MISMATCH, CCSDS_TC_DISCARD_FILL,
        CCSDS_TC_FRAME_AD, CCSDS_TC_FRAME_BC, CCSDS_TC_SEQ_UNSEGMENTED, CCSDS_TC_STREAM_ACCEPTED,
        CCSDS_TC_STREAM_DISCARDED, CCSDS_TC_TABLE_WORDS, ccsds_clcw_decode, ccsds_clcw_encode,
        ccsds_clcw_t, ccsds_tc_config_check, ccsds_tc_content_t, ccsds_tc_control_decode,
        ccsds_tc_control_encode, ccsds_tc_control_t, ccsds_tc_decode, ccsds_tc_encode,
        ccsds_tc_fields_t, ccsds_tc_frame_t, ccsds_tc_header_decode, ccsds_tc_header_t,
        ccsds_tc_peek_length, ccsds_tc_stream_item_t, ccsds_tc_stream_next, ccsds_tc_table_deinit,
        ccsds_tc_table_init, ccsds_tc_table_t,
    };
    let (mc, vcs, maps) = tc_channels();
    let mut det = detail();
    let ad = ccsds_tc_fields_t {
        frame_type: bb(CCSDS_TC_FRAME_AD),
        scid: bb(0x155),
        vcid: bb(1),
        sequence_number: bb(4),
        ..ccsds_tc_fields_t::default()
    };
    let seg = ccsds_tc_fields_t {
        vcid: bb(2),
        segment_header: bb(1),
        sequence_flags: bb(CCSDS_TC_SEQ_UNSEGMENTED),
        map_id: bb(9),
        ..ad
    };
    let set_vr = ccsds_tc_control_t {
        command: bb(CCSDS_TC_CONTROL_SET_VR),
        set_vr_value: bb(7),
    };
    let bc = ccsds_tc_fields_t {
        frame_type: bb(CCSDS_TC_FRAME_BC),
        ..ad
    };
    let user = [1_u8, 2, 3];
    let content = ccsds_tc_content_t {
        user_data: user.as_ptr(),
        user_data_len: bb(3),
        ..ccsds_tc_content_t::default()
    };
    let one = ccsds_tc_content_t {
        user_data: user.as_ptr(),
        user_data_len: bb(1),
        ..ccsds_tc_content_t::default()
    };
    let command = ccsds_tc_content_t {
        control: set_vr,
        ..ccsds_tc_content_t::default()
    };
    // The AD frame of `tc/ad.json` followed by two octets of fill, in one data unit.
    let mut unit = [0x55_u8; 12];
    let mut two = [0_u8; 16];
    let mut view = ccsds_tc_frame_t::default();
    let mut header = ccsds_tc_header_t::default();
    let mut control = ccsds_tc_control_t::default();
    let mut clcw = ccsds_clcw_t::default();
    let (mut n, mut word, mut anomalies) = (0_usize, 0_u32, 0_u32);
    let mut octets = [0_u8; 3];
    let mut table_store = ccsds_tc_table_t {
        words: [0; CCSDS_TC_TABLE_WORDS],
    };
    let table = &raw mut table_store;
    // SAFETY: every pointer is to a live local; lengths are those of the buffers; `table` points
    // to caller-provided storage.
    unsafe {
        t.check(ccsds_tc_config_check(&raw const mc.pc, &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_tc_table_init(
                table,
                &raw const mc,
                vcs.as_ptr(),
                bb(2),
                maps.as_ptr(),
                bb(1),
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_tc_encode(
                table,
                &raw const ad,
                &raw const content,
                unit.as_mut_ptr(),
                unit.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 10
                && unit.get(8..10) == Some(&[0xE0, 0xC0][..]),
        );
        t.check(
            ccsds_tc_encode(
                table,
                &raw const bc,
                &raw const command,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 10,
        );
        t.check(
            ccsds_tc_encode(
                table,
                &raw const seg,
                &raw const one,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 13,
        );
        t.check(
            ccsds_tc_peek_length(unit.as_ptr(), bb(5), &raw mut n, &raw mut det) == CCSDS_OK
                && n == 10,
        );
        t.check(
            ccsds_tc_header_decode(unit.as_ptr(), bb(5), &raw mut header, &raw mut det) == CCSDS_OK
                && header.scid == 0x155
                && header.sequence_number == 4,
        );
        t.check(
            ccsds_tc_decode(
                two.as_ptr(),
                bb(13),
                table,
                bb(CCSDS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK
                && view.has_segment_header
                && view.layout.security_header.len == 3,
        );
        let mut s_offset = bb(0);
        let mut s_item = ccsds_tc_stream_item_t::default();
        t.check(
            ccsds_tc_stream_next(
                unit.as_ptr(),
                unit.len(),
                &raw mut s_offset,
                table,
                usize::MAX,
                bb(CCSDS_MODE_STRICT),
                &raw mut s_item,
                &raw mut det,
            ) == CCSDS_OK
                && s_item.kind == CCSDS_TC_STREAM_ACCEPTED
                && s_item.range.len == 10
                && s_offset == 10,
        );
        unit[7] ^= bb(1);
        s_offset = bb(0);
        t.check(
            ccsds_tc_stream_next(
                unit.as_ptr(),
                unit.len(),
                &raw mut s_offset,
                table,
                usize::MAX,
                bb(CCSDS_MODE_STRICT),
                &raw mut s_item,
                &raw mut det,
            ) == CCSDS_OK
                && s_item.kind == CCSDS_TC_STREAM_DISCARDED
                && s_item.discard_reason == CCSDS_TC_DISCARD_FECF_MISMATCH
                && s_offset == 10,
        );
        t.check(
            ccsds_tc_stream_next(
                unit.as_ptr(),
                unit.len(),
                &raw mut s_offset,
                table,
                usize::MAX,
                bb(CCSDS_MODE_STRICT),
                &raw mut s_item,
                &raw mut det,
            ) == CCSDS_OK
                && s_item.kind == CCSDS_TC_STREAM_DISCARDED
                && s_item.discard_reason == CCSDS_TC_DISCARD_FILL
                && s_offset == 12,
        );
        ccsds_tc_table_deinit(table);
        t.check(
            ccsds_tc_control_encode(
                &raw const set_vr,
                octets.as_mut_ptr(),
                octets.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 3,
        );
        t.check(
            ccsds_tc_control_decode(octets.as_ptr(), bb(3), &raw mut control, &raw mut det)
                == CCSDS_OK
                && control == set_vr,
        );
        t.check(
            ccsds_tc_control_decode(octets.as_ptr(), bb(2), &raw mut control, &raw mut det)
                == CCSDS_ERR_RESERVED_VALUE,
        );
        t.check(
            ccsds_clcw_decode(
                bb(0x0114_0C2A),
                bb(CCSDS_MODE_STRICT),
                &raw mut clcw,
                &raw mut anomalies,
                &raw mut det,
            ) == CCSDS_OK
                && clcw.vcid == 5
                && anomalies == 0,
        );
        t.check(
            ccsds_clcw_encode(&raw const clcw, &raw mut word, &raw mut det) == CCSDS_OK
                && word == 0x0114_0C2A,
        );
    }
}

// ---- USLP (M2 WP-5 module 9)

/// USLP channels on SCID 0x155 (732.1 §5; M2 plan D14): a 64-octet variable-length physical
/// channel with an FECF, whose VC 4 has truncated frames of 12 octets and MAP 0; and a 32-octet
/// fixed-length one with VC 63 for OID frames.
fn uslp_channels() -> (
    ccsds_uslp_config_t,
    ccsds_uslp_vc_config_t,
    ccsds_uslp_map_config_t,
    ccsds_uslp_config_t,
    ccsds_uslp_vc_config_t,
) {
    let pc = ccsds_uslp_config_t {
        frame_type: CCSDS_USLP_FRAME_VARIABLE,
        fecf: bb(1),
        frame_len: bb(64),
        insert_zone_len: 0,
    };
    let vc = ccsds_uslp_vc_config_t {
        scid: bb(0x155),
        vcid: bb(4),
        frame_type: CCSDS_USLP_FRAME_VARIABLE,
        truncated_frame_len: bb(12),
        ..ccsds_uslp_vc_config_t::default()
    };
    let map = ccsds_uslp_map_config_t {
        scid: bb(0x155),
        vcid: bb(4),
        ..ccsds_uslp_map_config_t::default()
    };
    let fixed = ccsds_uslp_config_t {
        frame_type: CCSDS_USLP_FRAME_FIXED,
        frame_len: bb(32),
        ..pc
    };
    let oid_vc = ccsds_uslp_vc_config_t {
        vcid: CCSDS_USLP_OID_VCID,
        frame_type: CCSDS_USLP_FRAME_FIXED,
        truncated_frame_len: 0,
        ..vc
    };
    (pc, vc, map, fixed, oid_vc)
}

/// The C ABI of `ccsds-uslp` (USLP-001…USLP-016; M2 plan D14).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn uslp(t: &mut Tally) {
    let (pc, vc, map, fixed, oid_vc) = uslp_channels();
    let mut det = detail();
    // VC 3 carries the full frames: a VC with a truncated frame length (VC 4) carries only
    // truncated frames (OI-48).
    let vc3 = ccsds_uslp_vc_config_t {
        vcid: bb(3),
        truncated_frame_len: 0,
        ..vc
    };
    let map3 = ccsds_uslp_map_config_t { vcid: bb(3), ..map };
    let trunc_channel = ccsds_uslp_channel_t {
        scid: bb(0x155),
        vcid: bb(4),
        ..ccsds_uslp_channel_t::default()
    };
    let fields = ccsds_uslp_fields_t {
        channel: ccsds_uslp_channel_t {
            scid: bb(0x155),
            vcid: bb(3),
            ..ccsds_uslp_channel_t::default()
        },
        kind: CCSDS_USLP_KIND_EXPEDITED,
        vcf_count: 0,
    };
    let tfdz = [0xD0_u8; 3];
    let content = ccsds_uslp_content_t {
        tfdf: ccsds_uslp_tfdf_t {
            rule: CCSDS_USLP_RULE_OCTET_STREAM,
            upid: CCSDS_USLP_UPID_OCTET_STREAM,
            pointer: 0,
        },
        tfdz: tfdz.as_ptr(),
        tfdz_len: bb(3),
        ..ccsds_uslp_content_t::default()
    };
    let seven = [0x31_u8; 7];
    let truncated = ccsds_uslp_content_t {
        tfdf: ccsds_uslp_tfdf_t {
            rule: CCSDS_USLP_RULE_NO_SEGMENTATION,
            ..content.tfdf
        },
        tfdz: seven.as_ptr(),
        tfdz_len: bb(7),
        ..ccsds_uslp_content_t::default()
    };
    let oid_fields = ccsds_uslp_fields_t {
        channel: ccsds_uslp_channel_t {
            vcid: CCSDS_USLP_OID_VCID,
            ..fields.channel
        },
        ..fields
    };
    let idle = ccsds_uslp_content_t::default();
    let mut frame = [0_u8; 64];
    let mut two = [0_u8; 64];
    let mut view = ccsds_uslp_frame_t::default();
    let mut n = 0_usize;
    let mut oid_store = oid_storage();
    let oid = &raw mut oid_store;
    let vcs = [vc, vc3];
    let map_list = [map, map3];
    let mut table_store = ccsds_uslp_table_t {
        words: [0; CCSDS_USLP_TABLE_WORDS],
    };
    let table = &raw mut table_store;
    // SAFETY: every pointer is to a live local; lengths are those of the buffers; `oid` and
    // `table` point to caller-provided storage.
    unsafe {
        t.check(ccsds_uslp_config_check(&raw const pc, &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_uslp_table_init(
                table,
                &raw const pc,
                vcs.as_ptr(),
                bb(2),
                map_list.as_ptr(),
                bb(2),
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_uslp_encode(
                table,
                &raw const fields,
                &raw const content,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 13,
        );
        t.check(
            ccsds_uslp_encode(
                table,
                &raw const fields,
                &raw const content,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && two == frame,
        );
        t.check(
            ccsds_uslp_peek_length(frame.as_ptr(), bb(6), table, &raw mut n, &raw mut det)
                == CCSDS_OK
                && n == 13,
        );
        t.check(
            ccsds_uslp_decode(
                frame.as_ptr(),
                bb(13),
                table,
                bb(CCSDS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == CCSDS_OK
                && view.layout.tfdz.len == 3
                && !view.truncated,
        );
        let mut us_offset = bb(0);
        let mut us_item = ccsds_uslp_stream_item_t::default();
        t.check(
            ccsds_uslp_stream_next(
                frame.as_ptr(),
                bb(13),
                &raw mut us_offset,
                table,
                usize::MAX,
                bb(CCSDS_MODE_STRICT),
                &raw mut us_item,
                &raw mut det,
            ) == CCSDS_OK
                && us_item.kind == CCSDS_USLP_STREAM_ACCEPTED
                && us_offset == 13,
        );
        t.check(
            ccsds_uslp_encode_truncated(
                table,
                &raw const trunc_channel,
                &raw const truncated,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 12,
        );
        ccsds_uslp_table_deinit(table);
        t.check(
            ccsds_uslp_table_init(
                table,
                &raw const fixed,
                &raw const oid_vc,
                bb(1),
                null(),
                0,
                &raw mut det,
            ) == CCSDS_OK,
        );
        t.check(ccsds_oid_generator_init(oid, bb(CCSDS_OID_GALOIS), &raw mut det) == CCSDS_OK);
        t.check(
            ccsds_uslp_encode_oid(
                table,
                &raw const oid_fields,
                &raw const idle,
                oid,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == CCSDS_OK
                && n == 32
                && frame.get(10..14) == Some(&[0xFF; 4][..]),
        );
        ccsds_oid_generator_deinit(oid);
        ccsds_uslp_table_deinit(table);
    }
}

// ---- end USLP

/// Builds a frame input for `farm1_handle`.
const fn farm1_frame_in(wire: &[u8]) -> ccsds_farm1_input_t {
    ccsds_farm1_input_t {
        kind: CCSDS_FARM1_INPUT_FRAME,
        buffer_available: 1,
        no_rf_available: 0,
        no_bit_lock: 0,
        data: wire.as_ptr(),
        data_len: wire.len(),
    }
}

/// The FARM-1 handle (M3 WP-6): init, a step that delivers an FDU, a step that refuses, the
/// read-only status, and deinit.
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
fn farm1_handle(t: &mut Tally) {
    let mut det = detail();
    let mut storage = ccsds_farm1_t {
        words: [0; CCSDS_FARM1_WORDS],
    };
    let h = &raw mut storage;
    let cfg = ccsds_farm1_config_t {
        scid: bb(42),
        vc_id: bb(1),
        fecf: 0,
        max_frame_len: 64,
        status: 0,
        retransmission_allowed: 1,
        window: bb(8),
        positive_window: 0,
        v_r: 0,
    };
    let fdu = bb([1_u8, 2, 3]);
    // Minimal 8-octet TC Type-AD frames (5-octet header + 3-octet FDU, SCID 42, no FECF).
    let ad_wire = bb([0x00_u8, 42, 0x04, 0x07, 0, fdu[0], fdu[1], fdu[2]]);
    let foreign_wire = bb([0x00_u8, 42, 0x08, 0x07, 0, fdu[0], fdu[1], fdu[2]]);
    let ahead_wire = bb([0x00_u8, 42, 0x04, 0x07, bb(5), fdu[0], fdu[1], fdu[2]]);
    let (ad, foreign, ahead) = (
        farm1_frame_in(&ad_wire),
        farm1_frame_in(&foreign_wire),
        farm1_frame_in(&ahead_wire),
    );
    let release = ccsds_farm1_input_t {
        kind: CCSDS_FARM1_INPUT_BUFFER_RELEASED,
        data: null(),
        data_len: 0,
        ..ad
    };
    let mut out = [0_u8; 8];
    let mut actions = ccsds_farm1_actions_t::default();
    let mut status = ccsds_farm1_status_t::default();
    // SAFETY: the storage is a live local of the published type, and the handle is a pointer to
    // it; every other pointer is to a live local, and the input's data to a live array.
    unsafe {
        t.check(ccsds_farm1_init(h, &raw const cfg, &raw mut det) == CCSDS_OK);
        // A frame of another Virtual Channel is refused and changes nothing (COP-037).
        t.check(
            ccsds_farm1_step(
                h,
                &raw const foreign,
                bb(0),
                out.as_mut_ptr(),
                out.len(),
                &raw mut actions,
                &raw mut det,
            ) == CCSDS_ERR_UNKNOWN_CHANNEL,
        );
        t.check(
            ccsds_farm1_step(
                h,
                &raw const ad,
                bb(0),
                out.as_mut_ptr(),
                out.len(),
                &raw mut actions,
                &raw mut det,
            ) == CCSDS_OK
                && actions.count == 1
                && actions.items[0].kind == CCSDS_FARM1_ACTION_DELIVER
                && out[..3] == fdu,
        );
        t.check(
            ccsds_farm1_step(
                h,
                &raw const release,
                bb(1),
                out.as_mut_ptr(),
                bb(0),
                &raw mut actions,
                &raw mut det,
            ) == CCSDS_OK
                && actions.count == 0,
        );
        // N(S) 5 is outside the window of 8: Discard and Lockout, with no octet to write.
        t.check(
            ccsds_farm1_step(
                h,
                &raw const ahead,
                bb(2),
                out.as_mut_ptr(),
                bb(0),
                &raw mut actions,
                &raw mut det,
            ) == CCSDS_OK
                && actions.count == 2,
        );
        t.check(
            ccsds_farm1_status(h, &raw mut status, &raw mut det) == CCSDS_OK
                && status.state == 3
                && status.v_r == 1,
        );
        ccsds_farm1_deinit(h);
        t.check(ccsds_farm1_status(h, &raw mut status, &raw mut det) == CCSDS_ERR_INVALID_HANDLE);
    }
}

/// The FOP-1 handle (M3 WP-6): init, directive, request, transmit response, timeout, the
/// read-only deadline and status, and deinit.
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(
    clippy::large_stack_arrays,
    reason = "a C caller declares the 18 KB storage of the handle as a local too (CABI-031); \
              the exerciser has 256 KB of stack"
)]
#[expect(
    clippy::too_many_lines,
    reason = "exercises both TC and USLP FOP-1 handles in one function"
)]
fn fop1_handle(t: &mut Tally) {
    let mut det = detail();
    let mut storage = ccsds_fop1_t {
        words: [0; CCSDS_FOP1_WORDS],
    };
    let h = &raw mut storage;
    let cfg = ccsds_fop1_config_t {
        protocol: CCSDS_FOP1_PROTOCOL_TC,
        scid: bb(42),
        vc_id: bb(1),
        fecf: 1,
        max_frame_len: bb(64),
        t1_initial_us: bb(1000),
        transmission_limit: 2,
        timeout_type: CCSDS_FOP1_TIMEOUT_TT0,
        sliding_window_k: bb(3),
        ad_repetitions: 1,
        bc_repetitions: 1,
        map_count: 0,
        map_ids: [0; 16],
    };
    let fdu = bb([0xDE_u8, 0xAD]);
    let base = ccsds_fop1_input_t {
        kind: CCSDS_FOP1_INPUT_TIMEOUT,
        handle: 1,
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
    };
    let initiate = ccsds_fop1_input_t {
        kind: CCSDS_FOP1_INPUT_DIRECTIVE,
        directive: CCSDS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK,
        ..base
    };
    let request = ccsds_fop1_input_t {
        kind: CCSDS_FOP1_INPUT_REQUEST_AD,
        data: fdu.as_ptr(),
        data_len: fdu.len(),
        ..base
    };
    let done = ccsds_fop1_input_t {
        kind: CCSDS_FOP1_INPUT_TRANSMIT_DONE,
        frame_kind: CCSDS_FOP1_FRAME_AD,
        accepted: 1,
        ..base
    };
    let mut out = [0_u8; 64];
    let mut actions = ccsds_fop1_actions_t::default();
    let mut status = ccsds_fop1_status_t::default();
    let (mut armed, mut deadline) = (0_u8, 0_u64);
    let (out_ptr, actions_ptr, det_ptr) = (out.as_mut_ptr(), &raw mut actions, &raw mut det);
    // SAFETY: as for the FARM-1 handle.
    unsafe {
        t.check(ccsds_fop1_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        let step = |input: &ccsds_fop1_input_t, now: u64, cap: usize| {
            ccsds_fop1_step(h, input, now, out_ptr, cap, actions_ptr, det_ptr)
        };
        t.check(step(&initiate, bb(1), 64) == CCSDS_OK);
        // A frame buffer too short for the frame fails and changes nothing; only while the Type-AD
        // Out flag is Ready is a frame built, so this comes before the request that is sent.
        t.check(step(&request, bb(2), bb(4)) == CCSDS_ERR_BUFFER_TOO_SMALL);
        t.check(step(&request, bb(2), 64) == CCSDS_OK);
        t.check(step(&done, bb(3), 64) == CCSDS_OK);
        t.check(
            ccsds_fop1_next_deadline(h, &raw mut armed, &raw mut deadline, &raw mut det)
                == CCSDS_OK
                && armed == 1
                && deadline == 1002,
        );
        t.check(step(&base, bb(1002), 64) == CCSDS_OK);
        t.check(
            actions
                .items
                .get(..actions.count)
                .is_some_and(|list| list.iter().any(|a| a.kind == CCSDS_FOP1_ACTION_TRANSMIT)),
        );
        t.check(
            ccsds_fop1_status(h, &raw mut status, &raw mut det) == CCSDS_OK
                && status.state == 1
                && status.sent_queue_len == 1,
        );
        ccsds_fop1_deinit(h);
        t.check(ccsds_fop1_status(h, &raw mut status, &raw mut det) == CCSDS_ERR_INVALID_HANDLE);
        // USLP FOP-1 target (DF-19, USLP-013): reuses `storage` in place.
        let mut uslp_cfg = ccsds_fop1_config_t {
            protocol: CCSDS_FOP1_PROTOCOL_USLP,
            scid: bb(0x155),
            vc_id: bb(5),
            map_count: 1,
            ..cfg
        };
        uslp_cfg.map_ids[0] = bb(2);
        let uslp_req = ccsds_fop1_input_t {
            map_id: bb(2),
            tfdf_rule: CCSDS_USLP_RULE_NO_SEGMENTATION,
            tfdf_upid: CCSDS_USLP_UPID_OCTET_STREAM,
            ..request
        };
        t.check(ccsds_fop1_init(h, &raw const uslp_cfg, det_ptr) == CCSDS_OK);
        t.check(step(&initiate, bb(1), 64) == CCSDS_OK);
        t.check(step(&uslp_req, bb(2), 64) == CCSDS_OK);
        t.check(
            actions
                .items
                .get(..actions.count)
                .is_some_and(|list| list.iter().any(|a| a.kind == CCSDS_FOP1_ACTION_TRANSMIT)),
        );
        t.check(
            ccsds_fop1_status(h, &raw mut status, &raw mut det) == CCSDS_OK
                && status.state == 1
                && status.sent_queue_len == 1,
        );
        ccsds_fop1_deinit(h);
    }
}

/// The generation engine handles of the link engines (M4 WP-7a; CABI-030…032, CABI-040).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one call sequence per engine, as the other handle groups"
)]
fn link_generation_handles(t: &mut Tally) {
    let mut det = detail();
    let channel = |protocol, vc_id| ccsds_link_channel_t {
        protocol,
        vc_id,
        aos_edition: 0,
        uslp_upid: 0,
        uslp_map: 0,
        uslp_qos: CCSDS_LINK_QOS_SEQUENCE_CONTROLLED,
    };
    let mut out = [0_u8; 64];
    let det_ptr = &raw mut det;

    // PacketGenerator, TM.
    let mut pg = ccsds_packet_generator_t {
        words: [0; CCSDS_PACKET_GENERATOR_WORDS],
    };
    let h = &raw mut pg;
    let cfg = ccsds_packet_generator_config_t {
        channel: channel(CCSDS_LINK_PROTOCOL_TM, bb(1)),
        field_len: bb(16),
        space_packets: 1,
        encapsulation_packets: 1,
        max_packet_len: 64,
        idle_policy: CCSDS_LINK_IDLE_POLICY_OID,
        idle_packet_kind: CCSDS_LINK_IDLE_PACKET_ENCAPSULATION,
        idle_pattern: 0,
        release_deadline_us: bb(500),
    };
    let packet = bb([
        0x00_u8, 0x05, 0xC0, 0x00, 0x00, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    ]);
    let submit = ccsds_packet_generator_input_t {
        kind: CCSDS_PACKET_GENERATOR_INPUT_SUBMIT_PACKET,
        data: packet.as_ptr(),
        data_len: packet.len(),
        config: cfg,
    };
    let release = ccsds_packet_generator_input_t {
        kind: CCSDS_PACKET_GENERATOR_INPUT_RELEASE,
        data: null(),
        data_len: 0,
        config: cfg,
    };
    let mut actions = ccsds_packet_generator_actions_t::default();
    let mut status = ccsds_packet_generator_status_t::default();
    let (mut armed, mut deadline) = (0_u8, 0_u64);
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(ccsds_packet_generator_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        let a = &raw mut actions;
        t.check(
            ccsds_packet_generator_step(
                h,
                &raw const submit,
                bb(1),
                out.as_mut_ptr(),
                64,
                a,
                det_ptr,
            ) == CCSDS_OK,
        );
        t.check(
            ccsds_packet_generator_next_deadline(h, &raw mut armed, &raw mut deadline, det_ptr)
                == CCSDS_OK,
        );
        t.check(
            ccsds_packet_generator_step(
                h,
                &raw const release,
                bb(2),
                out.as_mut_ptr(),
                64,
                a,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 1,
        );
        t.check(
            ccsds_packet_generator_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.fields_out == 1,
        );
        ccsds_packet_generator_deinit(h);
        t.check(
            ccsds_packet_generator_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE,
        );
    }

    // AccessGenerator, TM.
    let mut ag = ccsds_access_generator_t {
        words: [0; CCSDS_ACCESS_GENERATOR_WORDS],
    };
    let h = &raw mut ag;
    let cfg = ccsds_access_generator_config_t {
        channel: channel(CCSDS_LINK_PROTOCOL_TM, bb(2)),
        field_len: bb(4),
        max_sdu_len: 0,
        idle_pattern: 0x55,
    };
    let sdu = bb([1_u8, 2, 3, 4]);
    let submit = ccsds_access_generator_input_t {
        kind: CCSDS_ACCESS_GENERATOR_INPUT_SUBMIT_SDU,
        data: sdu.as_ptr(),
        data_len: sdu.len(),
        config: cfg,
    };
    let release = ccsds_access_generator_input_t {
        kind: CCSDS_ACCESS_GENERATOR_INPUT_RELEASE,
        data: null(),
        data_len: 0,
        config: cfg,
    };
    let mut actions = ccsds_access_generator_actions_t::default();
    let mut status = ccsds_access_generator_status_t::default();
    // SAFETY: as above.
    unsafe {
        t.check(ccsds_access_generator_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        let a = &raw mut actions;
        t.check(
            ccsds_access_generator_step(h, &raw const submit, out.as_mut_ptr(), 64, a, det_ptr)
                == CCSDS_OK,
        );
        t.check(
            ccsds_access_generator_step(h, &raw const release, out.as_mut_ptr(), 64, a, det_ptr)
                == CCSDS_OK
                && actions.count == 1,
        );
        t.check(
            ccsds_access_generator_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.fields_out == 1,
        );
        ccsds_access_generator_deinit(h);
        t.check(
            ccsds_access_generator_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE,
        );
    }

    // BitstreamGenerator, AOS.
    let mut bg = ccsds_bitstream_generator_t {
        words: [0; CCSDS_BITSTREAM_GENERATOR_WORDS],
    };
    let h = &raw mut bg;
    let cfg = ccsds_bitstream_generator_config_t {
        channel: channel(CCSDS_LINK_PROTOCOL_AOS, bb(3)),
        field_len: bb(6),
        idle_pattern: 0,
    };
    let bits = bb([0x01_u8, 0x23, 0x45, 0x67]);
    let submit = ccsds_bitstream_generator_input_t {
        kind: CCSDS_BITSTREAM_GENERATOR_INPUT_SUBMIT_BITS,
        data: bits.as_ptr(),
        data_len: bits.len(),
        bit_len: 32,
        config: cfg,
    };
    let release = ccsds_bitstream_generator_input_t {
        kind: CCSDS_BITSTREAM_GENERATOR_INPUT_RELEASE,
        data: null(),
        data_len: 0,
        bit_len: 0,
        config: cfg,
    };
    let mut actions = ccsds_bitstream_generator_actions_t::default();
    let mut status = ccsds_bitstream_generator_status_t::default();
    // SAFETY: as above.
    unsafe {
        t.check(ccsds_bitstream_generator_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        let a = &raw mut actions;
        t.check(
            ccsds_bitstream_generator_step(h, &raw const submit, out.as_mut_ptr(), 64, a, det_ptr)
                == CCSDS_OK,
        );
        t.check(
            ccsds_bitstream_generator_step(h, &raw const release, out.as_mut_ptr(), 64, a, det_ptr)
                == CCSDS_OK
                && actions.count == 1,
        );
        t.check(
            ccsds_bitstream_generator_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.fields_out == 1,
        );
        ccsds_bitstream_generator_deinit(h);
        t.check(
            ccsds_bitstream_generator_status(h, &raw mut status, det_ptr)
                == CCSDS_ERR_INVALID_HANDLE,
        );
    }
}

#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one call sequence per engine, as the other handle groups"
)]
fn link_receiving_handles(t: &mut Tally) {
    let mut det = detail();
    let mut out = [0_u8; 128];
    let det_ptr = &raw mut det;

    // PacketExtractor, TM.
    let mut pe = ccsds_packet_extractor_t {
        words: [0; CCSDS_PACKET_EXTRACTOR_WORDS],
    };
    let h = &raw mut pe;
    let cfg = ccsds_packet_extractor_config_t {
        channel: ccsds_link_channel_t {
            protocol: CCSDS_LINK_PROTOCOL_TM,
            vc_id: 0,
            aos_edition: 0,
            uslp_upid: 0,
            uslp_map: 0,
            uslp_qos: CCSDS_LINK_QOS_SEQUENCE_CONTROLLED,
        },
        space_packets: 1,
        encapsulation_packets: 1,
        max_packet_len: bb(64),
        deliver_incomplete: 0,
        deliver_idle: 0,
    };
    let field = bb([
        0x00_u8, 0x05, 0xC0, 0x00, 0x00, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    ]);
    let input = ccsds_packet_extractor_input_t {
        kind: CCSDS_PACKET_EXTRACTOR_INPUT_DATA_FIELD,
        data: field.as_ptr(),
        data_len: field.len(),
        header_pointer_present: 1,
        header_pointer: 0,
        gap: 0,
        config: cfg,
    };
    let mut actions = ccsds_packet_extractor_actions_t::default();
    let mut status = ccsds_packet_extractor_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(ccsds_packet_extractor_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        t.check(
            ccsds_packet_extractor_step(
                h,
                &raw const input,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 1,
        );
        t.check(
            ccsds_packet_extractor_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.packets_out == 1,
        );
        ccsds_packet_extractor_deinit(h);
        t.check(
            ccsds_packet_extractor_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE,
        );
    }

    // FrameReceiver, TM: a frame of 16 octets on VC 1 (132.0 §4.1.2), then a Frame Loss signal.
    let mut fr = ccsds_frame_receiver_t {
        words: [0; CCSDS_FRAME_RECEIVER_WORDS],
    };
    let h = &raw mut fr;
    let mut cfg = ccsds_frame_receiver_config_t {
        frame_len: bb(16),
        vc_count: 1,
        ..ccsds_frame_receiver_config_t::default()
    };
    cfg.protocol = CCSDS_LINK_PROTOCOL_TM;
    cfg.vcs[0] = ccsds_frame_receiver_vc_t {
        vc_id: 1,
        content: CCSDS_LINK_CONTENT_PACKETS,
        ..ccsds_frame_receiver_vc_t::default()
    };
    let frame = bb([
        0x12_u8, 0x32, 0x00, 0x00, 0x18, 0x00, 0x00, 0x05, 0xC0, 0x00, 0x00, 0x09, 1, 2, 3, 4,
    ]);
    let frame_input = ccsds_frame_receiver_input_t {
        kind: CCSDS_FRAME_RECEIVER_INPUT_FRAME,
        data: frame.as_ptr(),
        data_len: frame.len(),
        reason: 0,
        config: cfg,
    };
    let loss_input = ccsds_frame_receiver_input_t {
        kind: CCSDS_FRAME_RECEIVER_INPUT_FRAME_LOSS,
        data: null(),
        data_len: 0,
        reason: 0,
        config: cfg,
    };
    let mut actions = ccsds_frame_receiver_actions_t::default();
    let mut status = ccsds_frame_receiver_status_t::default();
    // SAFETY: as above.
    unsafe {
        t.check(ccsds_frame_receiver_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        let a = &raw mut actions;
        t.check(
            ccsds_frame_receiver_step(h, &raw const frame_input, out.as_mut_ptr(), 64, a, det_ptr)
                == CCSDS_OK
                && actions.count == 1,
        );
        t.check(
            ccsds_frame_receiver_step(h, &raw const loss_input, out.as_mut_ptr(), 64, a, det_ptr)
                == CCSDS_OK
                && actions.count == 1,
        );
        t.check(
            ccsds_frame_receiver_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.frames_in == 1
                && status.frame_loss == 1,
        );
        ccsds_frame_receiver_deinit(h);
        t.check(
            ccsds_frame_receiver_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE,
        );
    }
}

#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(
    clippy::large_stack_arrays,
    reason = "the storage of the handle is 21 KB, within the 256 KB of the exerciser targets"
)]
fn link_mux_handle(t: &mut Tally) {
    let mut det = detail();
    let mut out = [0_u8; 128];
    let det_ptr = &raw mut det;

    // ChannelMux, TM: frames of 24 octets with one VC, an offered field, and an OID frame.
    let mut mx = ccsds_channel_mux_t {
        words: [0; CCSDS_CHANNEL_MUX_WORDS],
    };
    let h = &raw mut mx;
    let mut cfg = ccsds_channel_mux_config_t {
        protocol: CCSDS_LINK_PROTOCOL_TM,
        scid: 165,
        frame_len: bb(24),
        fecf: 1,
        tm_oid_vc: 1,
        vc_count: 1,
        ..ccsds_channel_mux_config_t::default()
    };
    cfg.vcs[0] = ccsds_channel_mux_vc_t {
        vc_id: 1,
        role: CCSDS_LINK_CONTENT_PACKETS,
        ..ccsds_channel_mux_vc_t::default()
    };
    let field = bb([0x5A_u8; 16]);
    let offer = ccsds_channel_mux_input_t {
        kind: CCSDS_CHANNEL_MUX_INPUT_OFFER,
        data: field.as_ptr(),
        data_len: field.len(),
        vc_id: 1,
        scope: 0,
        ocf: 0,
        pointer_present: 1,
        pointer: 0,
        route_present: 0,
        map_id: 0,
        qos: 0,
        cop_present: 0,
        cop_vcf_count: 0,
        cop_bypass: 0,
        cop_protocol_control: 0,
        config: cfg,
    };
    let opportunity = ccsds_channel_mux_input_t {
        kind: CCSDS_CHANNEL_MUX_INPUT_OPPORTUNITY,
        data: null(),
        data_len: 0,
        ..offer
    };
    let mut actions = ccsds_channel_mux_actions_t::default();
    let mut status = ccsds_channel_mux_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(ccsds_channel_mux_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        let a = &raw mut actions;
        t.check(
            ccsds_channel_mux_step(h, &raw const offer, out.as_mut_ptr(), 128, a, det_ptr)
                == CCSDS_OK
                && actions.count == 0,
        );
        t.check(
            ccsds_channel_mux_step(h, &raw const opportunity, out.as_mut_ptr(), 128, a, det_ptr)
                == CCSDS_OK
                && actions.count == 1,
        );
        t.check(
            ccsds_channel_mux_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.offers == 1
                && status.frames_out == 1,
        );
        ccsds_channel_mux_deinit(h);
        t.check(ccsds_channel_mux_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE);
    }
}

#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(
    clippy::large_stack_arrays,
    reason = "the storages of the handles are 9 KB and 33 KB, within the 256 KB of the exerciser targets"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one call sequence per engine, as the other handle groups"
)]
fn link_map_handles(t: &mut Tally) {
    let mut det = detail();
    let mut out = [0_u8; 128];
    let det_ptr = &raw mut det;
    let tc = ccsds_link_channel_t {
        protocol: CCSDS_LINK_PROTOCOL_TC,
        vc_id: 1,
        aos_edition: 0,
        uslp_upid: 0,
        uslp_map: 0,
        uslp_qos: CCSDS_LINK_QOS_SEQUENCE_CONTROLLED,
    };

    // MapSegmenter, TC: a VC with a Segment Header and the MAP 1; an SDU of 3 octets is one FDU.
    let mut sg = ccsds_map_segmenter_t {
        words: [0; CCSDS_MAP_SEGMENTER_WORDS],
    };
    let h = &raw mut sg;
    let mut cfg = ccsds_map_segmenter_config_t {
        channel: tc,
        max_fdu_len: bb(16),
        tc_segment_header: 1,
        map_count: 1,
        ..ccsds_map_segmenter_config_t::default()
    };
    cfg.maps[0] = ccsds_map_segmenter_map_t {
        map_id: 1,
        service: CCSDS_MAP_SERVICE_ANY,
        ..ccsds_map_segmenter_map_t::default()
    };
    let sdu = bb([1_u8, 2, 3]);
    let submit = ccsds_map_segmenter_input_t {
        kind: CCSDS_MAP_SEGMENTER_INPUT_SUBMIT_SDU,
        data: sdu.as_ptr(),
        data_len: sdu.len(),
        map_id: 1,
        handle: 0,
        qos: CCSDS_LINK_QOS_SEQUENCE_CONTROLLED,
        config: cfg,
    };
    let next = ccsds_map_segmenter_input_t {
        kind: CCSDS_MAP_SEGMENTER_INPUT_NEXT_FDU,
        data: null(),
        data_len: 0,
        handle: 7,
        ..submit
    };
    let mut actions = ccsds_map_segmenter_actions_t::default();
    let mut status = ccsds_map_segmenter_status_t::default();
    let (mut armed, mut deadline) = (1_u8, 1_u64);
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(ccsds_map_segmenter_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        t.check(
            ccsds_map_segmenter_step(
                h,
                &raw const submit,
                0,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 0,
        );
        t.check(
            ccsds_map_segmenter_step(
                h,
                &raw const next,
                0,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 1
                && actions.items[0].handle == 7
                && out[..4] == [0xC1, 1, 2, 3],
        );
        t.check(
            ccsds_map_segmenter_next_deadline(h, &raw mut armed, &raw mut deadline, det_ptr)
                == CCSDS_OK
                && armed == 0,
        );
        t.check(
            ccsds_map_segmenter_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.submitted == 1
                && status.fdus_out == 1,
        );
        ccsds_map_segmenter_deinit(h);
        t.check(
            ccsds_map_segmenter_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE,
        );
    }

    // MapReassembler, TC: the same FDU gives the SDU back.
    let mut ra = ccsds_map_reassembler_t {
        words: [0; CCSDS_MAP_REASSEMBLER_WORDS],
    };
    let h = &raw mut ra;
    let mut cfg = ccsds_map_reassembler_config_t {
        channel: tc,
        tc_segment_header: 1,
        map_count: 1,
        ..ccsds_map_reassembler_config_t::default()
    };
    cfg.maps[0] = ccsds_map_reassembler_map_t {
        vc_id: 1,
        map_id: 1,
        service: CCSDS_MAP_SERVICE_SDU,
        max_sdu_len: bb(16),
    };
    let fdu = bb([0xC1_u8, 1, 2, 3]);
    let input = ccsds_map_reassembler_input_t {
        kind: CCSDS_MAP_REASSEMBLER_INPUT_FDU,
        data: fdu.as_ptr(),
        data_len: fdu.len(),
        vc_id: 1,
        map_id: 0,
        gap: 0,
        config: cfg,
    };
    let mut actions = ccsds_map_reassembler_actions_t::default();
    let mut status = ccsds_map_reassembler_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(ccsds_map_reassembler_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        t.check(
            ccsds_map_reassembler_step(
                h,
                &raw const input,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 1
                && out[..3] == [1, 2, 3],
        );
        t.check(
            ccsds_map_reassembler_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.delivered == 1,
        );
        ccsds_map_reassembler_deinit(h);
        t.check(
            ccsds_map_reassembler_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE,
        );
    }
}

#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
fn link_cltu_handle(t: &mut Tally) {
    let mut det = detail();
    let mut out = [0_u8; 128];
    let det_ptr = &raw mut det;

    // CltuPacker, TC: one frame is held until the caller flushes the unit.
    let mut cp = ccsds_cltu_packer_t {
        words: [0; CCSDS_CLTU_PACKER_WORDS],
    };
    let h = &raw mut cp;
    let cfg = ccsds_cltu_packer_config_t {
        channel: ccsds_link_channel_t {
            protocol: CCSDS_LINK_PROTOCOL_TC,
            vc_id: 0,
            aos_edition: 0,
            uslp_upid: 0,
            uslp_map: 0,
            uslp_qos: CCSDS_LINK_QOS_SEQUENCE_CONTROLLED,
        },
        max_frames: bb(2),
        max_unit_len: bb(32),
    };
    let frame = bb([0x20_u8, 0x01, 0x00, 0x08, 0xAA, 0xBB, 0xCC, 0xDD]);
    let add = ccsds_cltu_packer_input_t {
        kind: CCSDS_CLTU_PACKER_INPUT_ADD_FRAME,
        data: frame.as_ptr(),
        data_len: frame.len(),
        qos: CCSDS_LINK_QOS_SEQUENCE_CONTROLLED,
        repetitions: 1,
        truncated: 0,
        config: cfg,
    };
    let flush = ccsds_cltu_packer_input_t {
        kind: CCSDS_CLTU_PACKER_INPUT_FLUSH,
        data: null(),
        data_len: 0,
        ..add
    };
    let mut actions = ccsds_cltu_packer_actions_t::default();
    let mut status = ccsds_cltu_packer_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(ccsds_cltu_packer_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        t.check(
            ccsds_cltu_packer_step(
                h,
                &raw const add,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 0,
        );
        t.check(
            ccsds_cltu_packer_step(
                h,
                &raw const flush,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 1
                && actions.items[0].frames == 1
                && out[..8] == frame[..],
        );
        t.check(
            ccsds_cltu_packer_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.frames_in == 1
                && status.units_out == 1,
        );
        ccsds_cltu_packer_deinit(h);
        t.check(ccsds_cltu_packer_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE);
    }
}

/// The sync codec functions and the ASM search handle (M5 WP-4; SYNC-001…SYNC-020): the CADU of a
/// frame, the randomizer in both directions, and a search over the CADU split into two chunks.
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(
    clippy::large_stack_arrays,
    reason = "a C caller declares the 64 KB storage of the handle as a local too (CABI-031); \
              the exerciser has 256 KB of stack"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn sync_handle(t: &mut Tally) {
    let mut det = detail();
    let det_ptr = &raw mut det;
    let cfg = ccsds_sync_search_config_t {
        protocol: bb(CCSDS_LINK_PROTOCOL_TM),
        frame_len: bb(3),
        asm_errors: bb(1),
    };
    let frame = bb([0x12_u8, 0x34, 0x56]);
    let mut cadu = [0_u8; 7];
    let mut cadu_len = 0_usize;
    // SAFETY: every pointer is to a live local of the type, valid for the length given.
    unsafe {
        t.check(
            ccsds_sync_attach(
                &raw const cfg,
                frame.as_ptr(),
                frame.len(),
                cadu.as_mut_ptr(),
                cadu.len(),
                &raw mut cadu_len,
                det_ptr,
            ) == CCSDS_OK
                && cadu_len == 7
                && cadu[..4] == [0x1A, 0xCF, 0xFC, 0x1D]
                && cadu[4..] == frame,
        );
        t.check(
            ccsds_sync_attach(
                &raw const cfg,
                frame.as_ptr(),
                frame.len(),
                cadu.as_mut_ptr(),
                6,
                &raw mut cadu_len,
                det_ptr,
            ) == CCSDS_ERR_BUFFER_TOO_SMALL,
        );
    }
    // The randomizer: both sequences are involutions; a value that is neither fails.
    let mut data = bb([1_u8, 2, 3, 4]);
    // SAFETY: `data` is a live array of 4 octets.
    unsafe {
        for sequence in [CCSDS_SYNC_RANDOMIZER_131071, CCSDS_SYNC_RANDOMIZER_255] {
            t.check(
                ccsds_sync_randomize(bb(sequence), data.as_mut_ptr(), data.len(), det_ptr)
                    == CCSDS_OK
                    && data != [1, 2, 3, 4],
            );
            t.check(
                ccsds_sync_randomize(sequence, data.as_mut_ptr(), data.len(), det_ptr) == CCSDS_OK
                    && data == [1, 2, 3, 4],
            );
        }
        t.check(
            ccsds_sync_randomize(bb(7), data.as_mut_ptr(), data.len(), det_ptr)
                == CCSDS_ERR_INVALID_CONFIG,
        );
    }
    // The search: the CADU in two chunks, one flipped bit in the ASM (tolerance 1).
    let mut storage = ccsds_sync_search_t {
        words: [0; CCSDS_SYNC_SEARCH_WORDS],
    };
    let h = &raw mut storage;
    let mut stream = bb(cadu);
    stream[0] ^= 0x01;
    let chunk = |data: &[u8]| ccsds_sync_search_input_t {
        kind: CCSDS_SYNC_SEARCH_INPUT_CHUNK,
        data: data.as_ptr(),
        data_len: data.len(),
        config: cfg,
    };
    let (first, second) = stream.split_at(3);
    let (first, second) = (chunk(first), chunk(second));
    let mut area = [0_u8; 64];
    let mut actions = ccsds_sync_search_actions_t {
        count: 0,
        items: [ccsds_sync_search_action_t::default(); CCSDS_SYNC_SEARCH_MAX_ACTIONS],
    };
    let mut status = ccsds_sync_search_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(ccsds_sync_search_init(h, &raw const cfg, det_ptr) == CCSDS_OK);
        t.check(
            ccsds_sync_search_step(
                h,
                &raw const first,
                area.as_mut_ptr(),
                area.len(),
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 0,
        );
        t.check(
            ccsds_sync_search_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.state == CCSDS_SYNC_SEARCH_STATE_SEARCHING,
        );
        t.check(
            ccsds_sync_search_step(
                h,
                &raw const second,
                area.as_mut_ptr(),
                area.len(),
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 1
                && actions.items[0].errors == 1
                && actions.items[0].skipped_bits == 0
                && actions.items[0].unit.offset == 0
                && actions.items[0].unit.len == 3
                && area[..3] == frame,
        );
        t.check(
            ccsds_sync_search_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.units_returned == 1
                && status.state == CCSDS_SYNC_SEARCH_STATE_SEARCHING,
        );
        // A chunk that ends inside a unit leaves the engine collecting; a reset ends that.
        let head = chunk(&cadu[..5]);
        t.check(
            ccsds_sync_search_step(
                h,
                &raw const head,
                area.as_mut_ptr(),
                area.len(),
                &raw mut actions,
                det_ptr,
            ) == CCSDS_OK
                && actions.count == 0,
        );
        t.check(
            ccsds_sync_search_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.state == CCSDS_SYNC_SEARCH_STATE_COLLECTING
                && status.partial_octets == 1,
        );
        let reset = ccsds_sync_search_input_t {
            kind: CCSDS_SYNC_SEARCH_INPUT_RESET,
            ..head
        };
        let reconfigure = ccsds_sync_search_input_t {
            kind: CCSDS_SYNC_SEARCH_INPUT_RECONFIGURE,
            data: null(),
            data_len: 0,
            ..head
        };
        for input in [reset, reconfigure] {
            t.check(
                ccsds_sync_search_step(
                    h,
                    &raw const input,
                    area.as_mut_ptr(),
                    area.len(),
                    &raw mut actions,
                    det_ptr,
                ) == CCSDS_OK
                    && actions.count == 0,
            );
        }
        t.check(
            ccsds_sync_search_status(h, &raw mut status, det_ptr) == CCSDS_OK
                && status.state == CCSDS_SYNC_SEARCH_STATE_SEARCHING
                && status.units_returned == 1,
        );
        ccsds_sync_search_deinit(h);
        t.check(ccsds_sync_search_status(h, &raw mut status, det_ptr) == CCSDS_ERR_INVALID_HANDLE);
    }
}

/// Calls every exported function of `ccsds-ffi`.
pub fn run(t: &mut Tally) {
    core(t);
    aos(t);
    spp(t);
    spp_state(t);
    time(t);
    epp(t);
    tm(t);
    tc(t);
    uslp(t);
    farm1_handle(t);
    fop1_handle(t);
    link_generation_handles(t);
    link_receiving_handles(t);
    link_mux_handle(t);
    link_map_handles(t);
    link_cltu_handle(t);
    sync_handle(t);
}
