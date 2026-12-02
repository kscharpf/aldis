//! Calls every function `aldis-ffi` exports, so that the panic-freedom link check covers the
//! C ABI (VER-010, M2 plan D16). Each call's status is checked on the target. Inputs pass
//! through `black_box`, so every path of each function stays reachable. The vector cases run
//! through the Rust API (`vectors.rs`); the C ABI's own vector run is the `aldis-ffi`
//! integration test on the host, so one call per function suffices here.

use core::hint::black_box as bb;
use core::ptr::null;

use aldis_ffi::aos::{
    ALDIS_AOS_CONTENT_BPDU, ALDIS_AOS_CONTENT_MPDU, ALDIS_AOS_EDITION_ISSUE5, ALDIS_AOS_OID_VCID,
    ALDIS_AOS_POINTER_NONE, ALDIS_AOS_POINTER_STARTS_AT, ALDIS_AOS_POINTER_VALID_BITS,
    ALDIS_AOS_TABLE_WORDS, aldis_aos_bpdu_decode, aldis_aos_config_check, aldis_aos_config_t,
    aldis_aos_content_t, aldis_aos_corrected_header_t, aldis_aos_decode, aldis_aos_encode,
    aldis_aos_encode_oid, aldis_aos_fhec_decode, aldis_aos_fhec_encode, aldis_aos_fields_t,
    aldis_aos_frame_t, aldis_aos_header_decode, aldis_aos_header_t, aldis_aos_mc_config_t,
    aldis_aos_mpdu_decode, aldis_aos_pdu_t, aldis_aos_peek_length, aldis_aos_table_deinit,
    aldis_aos_table_init, aldis_aos_table_t, aldis_aos_validate, aldis_aos_vc_config_t,
};
use aldis_ffi::crc::aldis_crc16;
use aldis_ffi::epp::{
    ALDIS_EPP_HEADER_AUTO, aldis_epp_check, aldis_epp_config_check, aldis_epp_config_t,
    aldis_epp_decode, aldis_epp_encode, aldis_epp_fields_t, aldis_epp_header_encode,
    aldis_epp_idle, aldis_epp_idle_header, aldis_epp_packet_t, aldis_epp_peek_length,
    aldis_epp_validate,
};
use aldis_ffi::error::{
    ALDIS_ERR_BUFFER_TOO_SMALL, ALDIS_ERR_INCOMPLETE, ALDIS_ERR_INVALID_CONFIG,
    ALDIS_ERR_INVALID_FIELD, ALDIS_ERR_INVALID_HANDLE, ALDIS_ERR_UNKNOWN_CHANNEL, ALDIS_OK,
};
use aldis_ffi::farm1::{
    ALDIS_FARM1_ACTION_DELIVER, ALDIS_FARM1_INPUT_BUFFER_RELEASED, ALDIS_FARM1_INPUT_FRAME,
    ALDIS_FARM1_WORDS, aldis_farm1_actions_t, aldis_farm1_config_t, aldis_farm1_deinit,
    aldis_farm1_init, aldis_farm1_input_t, aldis_farm1_status, aldis_farm1_status_t,
    aldis_farm1_step, aldis_farm1_t,
};
use aldis_ffi::fop1::{
    ALDIS_FOP1_ACTION_TRANSMIT, ALDIS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK,
    ALDIS_FOP1_FRAME_AD, ALDIS_FOP1_INPUT_DIRECTIVE, ALDIS_FOP1_INPUT_REQUEST_AD,
    ALDIS_FOP1_INPUT_TIMEOUT, ALDIS_FOP1_INPUT_TRANSMIT_DONE, ALDIS_FOP1_PROTOCOL_TC,
    ALDIS_FOP1_PROTOCOL_USLP, ALDIS_FOP1_TIMEOUT_TT0, ALDIS_FOP1_WORDS, aldis_fop1_actions_t,
    aldis_fop1_config_t, aldis_fop1_deinit, aldis_fop1_init, aldis_fop1_input_t,
    aldis_fop1_next_deadline, aldis_fop1_status, aldis_fop1_status_t, aldis_fop1_step,
    aldis_fop1_t,
};
use aldis_ffi::link::access::{
    ALDIS_ACCESS_GENERATOR_INPUT_RELEASE, ALDIS_ACCESS_GENERATOR_INPUT_SUBMIT_SDU,
    ALDIS_ACCESS_GENERATOR_WORDS, aldis_access_generator_actions_t,
    aldis_access_generator_config_t, aldis_access_generator_deinit, aldis_access_generator_init,
    aldis_access_generator_input_t, aldis_access_generator_status, aldis_access_generator_status_t,
    aldis_access_generator_step, aldis_access_generator_t,
};
use aldis_ffi::link::bitstream::{
    ALDIS_BITSTREAM_GENERATOR_INPUT_RELEASE, ALDIS_BITSTREAM_GENERATOR_INPUT_SUBMIT_BITS,
    ALDIS_BITSTREAM_GENERATOR_WORDS, aldis_bitstream_generator_actions_t,
    aldis_bitstream_generator_config_t, aldis_bitstream_generator_deinit,
    aldis_bitstream_generator_init, aldis_bitstream_generator_input_t,
    aldis_bitstream_generator_status, aldis_bitstream_generator_status_t,
    aldis_bitstream_generator_step, aldis_bitstream_generator_t,
};
use aldis_ffi::link::cltu::{
    ALDIS_CLTU_PACKER_INPUT_ADD_FRAME, ALDIS_CLTU_PACKER_INPUT_FLUSH, ALDIS_CLTU_PACKER_WORDS,
    aldis_cltu_packer_actions_t, aldis_cltu_packer_config_t, aldis_cltu_packer_deinit,
    aldis_cltu_packer_init, aldis_cltu_packer_input_t, aldis_cltu_packer_status,
    aldis_cltu_packer_status_t, aldis_cltu_packer_step, aldis_cltu_packer_t,
};
use aldis_ffi::link::common::ALDIS_LINK_CONTENT_PACKETS;
use aldis_ffi::link::common::{ALDIS_MAP_SERVICE_ANY, ALDIS_MAP_SERVICE_SDU};
use aldis_ffi::link::extractor::{
    ALDIS_PACKET_EXTRACTOR_INPUT_DATA_FIELD, ALDIS_PACKET_EXTRACTOR_WORDS,
    aldis_packet_extractor_actions_t, aldis_packet_extractor_config_t,
    aldis_packet_extractor_deinit, aldis_packet_extractor_init, aldis_packet_extractor_input_t,
    aldis_packet_extractor_status, aldis_packet_extractor_status_t, aldis_packet_extractor_step,
    aldis_packet_extractor_t,
};
use aldis_ffi::link::generator::{
    ALDIS_PACKET_GENERATOR_INPUT_RELEASE, ALDIS_PACKET_GENERATOR_INPUT_SUBMIT_PACKET,
    ALDIS_PACKET_GENERATOR_WORDS, aldis_packet_generator_actions_t,
    aldis_packet_generator_config_t, aldis_packet_generator_deinit, aldis_packet_generator_init,
    aldis_packet_generator_input_t, aldis_packet_generator_next_deadline,
    aldis_packet_generator_status, aldis_packet_generator_status_t, aldis_packet_generator_step,
    aldis_packet_generator_t,
};
use aldis_ffi::link::mux::{
    ALDIS_CHANNEL_MUX_INPUT_OFFER, ALDIS_CHANNEL_MUX_INPUT_OPPORTUNITY, ALDIS_CHANNEL_MUX_WORDS,
    aldis_channel_mux_actions_t, aldis_channel_mux_config_t, aldis_channel_mux_deinit,
    aldis_channel_mux_init, aldis_channel_mux_input_t, aldis_channel_mux_status,
    aldis_channel_mux_status_t, aldis_channel_mux_step, aldis_channel_mux_t,
    aldis_channel_mux_vc_t,
};
use aldis_ffi::link::reassembler::{
    ALDIS_MAP_REASSEMBLER_INPUT_FDU, ALDIS_MAP_REASSEMBLER_WORDS, aldis_map_reassembler_actions_t,
    aldis_map_reassembler_config_t, aldis_map_reassembler_deinit, aldis_map_reassembler_init,
    aldis_map_reassembler_input_t, aldis_map_reassembler_map_t, aldis_map_reassembler_status,
    aldis_map_reassembler_status_t, aldis_map_reassembler_step, aldis_map_reassembler_t,
};
use aldis_ffi::link::receiver::{
    ALDIS_FRAME_RECEIVER_INPUT_FRAME, ALDIS_FRAME_RECEIVER_INPUT_FRAME_LOSS,
    ALDIS_FRAME_RECEIVER_WORDS, aldis_frame_receiver_actions_t, aldis_frame_receiver_config_t,
    aldis_frame_receiver_deinit, aldis_frame_receiver_init, aldis_frame_receiver_input_t,
    aldis_frame_receiver_status, aldis_frame_receiver_status_t, aldis_frame_receiver_step,
    aldis_frame_receiver_t, aldis_frame_receiver_vc_t,
};
use aldis_ffi::link::segmenter::{
    ALDIS_MAP_SEGMENTER_INPUT_NEXT_FDU, ALDIS_MAP_SEGMENTER_INPUT_SUBMIT_SDU,
    ALDIS_MAP_SEGMENTER_WORDS, aldis_map_segmenter_actions_t, aldis_map_segmenter_config_t,
    aldis_map_segmenter_deinit, aldis_map_segmenter_init, aldis_map_segmenter_input_t,
    aldis_map_segmenter_map_t, aldis_map_segmenter_next_deadline, aldis_map_segmenter_status,
    aldis_map_segmenter_status_t, aldis_map_segmenter_step, aldis_map_segmenter_t,
};
use aldis_ffi::link::{
    ALDIS_LINK_IDLE_PACKET_ENCAPSULATION, ALDIS_LINK_IDLE_POLICY_OID, ALDIS_LINK_PROTOCOL_AOS,
    ALDIS_LINK_PROTOCOL_TC, ALDIS_LINK_PROTOCOL_TM, ALDIS_LINK_QOS_SEQUENCE_CONTROLLED,
    aldis_link_channel_t,
};
use aldis_ffi::ocf::{ALDIS_OCF_CLCW, ALDIS_OCF_SDLS_FSR, aldis_ocf_check, aldis_ocf_classify};
use aldis_ffi::oid::{
    ALDIS_OID_FIBONACCI, ALDIS_OID_GALOIS, ALDIS_OID_GENERATOR_WORDS, aldis_oid_generator_deinit,
    aldis_oid_generator_fill, aldis_oid_generator_init, aldis_oid_generator_t,
};
use aldis_ffi::spp::{
    ALDIS_SPP_MAX_PACKET_LEN, ALDIS_SPP_SECONDARY_ABSENT, ALDIS_SPP_SECONDARY_OPAQUE,
    ALDIS_SPP_SEQ_UNSEGMENTED, ALDIS_SPP_TELEMETRY, aldis_spp_config_check, aldis_spp_config_t,
    aldis_spp_decode, aldis_spp_encode, aldis_spp_fields_t, aldis_spp_idle,
    aldis_spp_octet_string_encode, aldis_spp_packet_t, aldis_spp_peek_length,
    aldis_spp_secondary_layout_t, aldis_spp_sequence_count_next, aldis_spp_split,
    aldis_spp_split_t,
};
use aldis_ffi::spp_state::{
    ALDIS_SPP_REASSEMBLER_WORDS, ALDIS_SPP_SEGMENTER_WORDS, ALDIS_SPP_TRACKER_WORDS,
    aldis_spp_reassembler_deinit, aldis_spp_reassembler_init, aldis_spp_reassembler_is_assembling,
    aldis_spp_reassembler_push, aldis_spp_reassembler_reset, aldis_spp_reassembler_t,
    aldis_spp_reassembly_t, aldis_spp_segmenter_config_t, aldis_spp_segmenter_deinit,
    aldis_spp_segmenter_init, aldis_spp_segmenter_next, aldis_spp_segmenter_remaining,
    aldis_spp_segmenter_t, aldis_spp_tracked_t, aldis_spp_tracker_config_t,
    aldis_spp_tracker_deinit, aldis_spp_tracker_forget, aldis_spp_tracker_init,
    aldis_spp_tracker_last, aldis_spp_tracker_len, aldis_spp_tracker_t, aldis_spp_tracker_track,
};
use aldis_ffi::sync::{
    ALDIS_SYNC_RANDOMIZER_255, ALDIS_SYNC_RANDOMIZER_131071, ALDIS_SYNC_SEARCH_INPUT_CHUNK,
    ALDIS_SYNC_SEARCH_INPUT_RECONFIGURE, ALDIS_SYNC_SEARCH_INPUT_RESET,
    ALDIS_SYNC_SEARCH_MAX_ACTIONS, ALDIS_SYNC_SEARCH_STATE_COLLECTING,
    ALDIS_SYNC_SEARCH_STATE_SEARCHING, ALDIS_SYNC_SEARCH_WORDS, aldis_sync_attach,
    aldis_sync_randomize, aldis_sync_search_action_t, aldis_sync_search_actions_t,
    aldis_sync_search_config_t, aldis_sync_search_deinit, aldis_sync_search_init,
    aldis_sync_search_input_t, aldis_sync_search_status, aldis_sync_search_status_t,
    aldis_sync_search_step, aldis_sync_search_t,
};
use aldis_ffi::time::{
    ALDIS_TIME_ASCII, ALDIS_TIME_CCS, ALDIS_TIME_CDS, ALDIS_TIME_CUC, aldis_time_ascii_encoded_len,
    aldis_time_ascii_format, aldis_time_ascii_options_t, aldis_time_ascii_parse,
    aldis_time_ascii_subset_parse, aldis_time_ascii_subset_t, aldis_time_ascii_t,
    aldis_time_convert, aldis_time_convert_config_t, aldis_time_cuc_from_ns, aldis_time_cuc_to_ns,
    aldis_time_decode, aldis_time_decode_implicit, aldis_time_decoded_t, aldis_time_encode,
    aldis_time_format_pfield, aldis_time_format_t, aldis_time_format_t_len, aldis_time_instant_t,
    aldis_time_pfield_parse, aldis_time_pfield_t, aldis_time_value_t,
};
use aldis_ffi::tm::{
    ALDIS_TM_CONTENT_PACKETS, ALDIS_TM_CONTENT_VCA_SDU, ALDIS_TM_POINTER_STARTS_AT,
    ALDIS_TM_TABLE_WORDS, aldis_tm_config_check, aldis_tm_config_t, aldis_tm_content_t,
    aldis_tm_decode, aldis_tm_decode_unchecked, aldis_tm_decode_unchecked_with,
    aldis_tm_decode_with, aldis_tm_encode, aldis_tm_encode_oid, aldis_tm_fields_t,
    aldis_tm_frame_t, aldis_tm_header_decode, aldis_tm_header_t, aldis_tm_mc_config_t,
    aldis_tm_peek_length, aldis_tm_table_deinit, aldis_tm_table_init, aldis_tm_table_t,
    aldis_tm_validate, aldis_tm_vc_config_t,
};
use aldis_ffi::{ALDIS_ABI_VERSION, aldis_abi_version, aldis_error_detail_t};
// ---- USLP (M2 WP-5 module 9)
use aldis_ffi::uslp::{
    ALDIS_USLP_FRAME_FIXED, ALDIS_USLP_FRAME_VARIABLE, ALDIS_USLP_KIND_EXPEDITED,
    ALDIS_USLP_OID_VCID, ALDIS_USLP_RULE_NO_SEGMENTATION, ALDIS_USLP_RULE_OCTET_STREAM,
    ALDIS_USLP_STREAM_ACCEPTED, ALDIS_USLP_TABLE_WORDS, ALDIS_USLP_UPID_OCTET_STREAM,
    aldis_uslp_channel_t, aldis_uslp_config_check, aldis_uslp_config_t, aldis_uslp_content_t,
    aldis_uslp_decode, aldis_uslp_encode, aldis_uslp_encode_oid, aldis_uslp_encode_truncated,
    aldis_uslp_fields_t, aldis_uslp_frame_t, aldis_uslp_map_config_t, aldis_uslp_peek_length,
    aldis_uslp_stream_item_t, aldis_uslp_stream_next, aldis_uslp_table_deinit,
    aldis_uslp_table_init, aldis_uslp_table_t, aldis_uslp_tfdf_t, aldis_uslp_vc_config_t,
};
// ---- end USLP
use aldis_ffi::{ALDIS_MODE_LENIENT, ALDIS_MODE_STRICT};

use crate::exercise::Tally;

/// A detail to pass to every call.
fn detail() -> aldis_error_detail_t {
    aldis_error_detail_t::default()
}

const PACKET: [u8; 10] = [0x18, 0x23, 0xC0, 0x07, 0x00, 0x03, 0xA0, 0xB0, 0xB1, 0xEE];

const fn spp_cfg() -> aldis_spp_config_t {
    aldis_spp_config_t {
        max_packet_len: ALDIS_SPP_MAX_PACKET_LEN,
    }
}

const fn spp_fields() -> aldis_spp_fields_t {
    aldis_spp_fields_t {
        packet_type: ALDIS_SPP_TELEMETRY,
        sequence_flags: ALDIS_SPP_SEQ_UNSEGMENTED,
        apid: bb(0x023),
        sequence_count: bb(7),
    }
}

fn format(code: u32) -> aldis_time_format_t {
    aldis_time_format_t {
        code,
        coarse_octets: bb(2),
        fine_octets: bb(1),
        ..aldis_time_format_t::default()
    }
}

fn absent_layout() -> aldis_spp_secondary_layout_t {
    aldis_spp_secondary_layout_t {
        kind: ALDIS_SPP_SECONDARY_ABSENT,
        time_format: format(ALDIS_TIME_CUC),
        ..aldis_spp_secondary_layout_t::default()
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
    let mut view = aldis_spp_packet_t::default();
    let mut out = [0_u8; 32];
    let (mut written, mut next) = (0_usize, 0_u16);
    // SAFETY: every pointer is to a live local; lengths are those of the buffers.
    unsafe {
        t.check(
            aldis_spp_decode(
                packet.as_ptr(),
                bb(10),
                bb(ALDIS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK
                && view.data.len == 4,
        );
        t.check(
            aldis_spp_peek_length(packet.as_ptr(), bb(3), &raw mut written, &raw mut det)
                == ALDIS_ERR_INCOMPLETE
                && det.needed == 6,
        );
        t.check(
            aldis_spp_encode(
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
            ) == ALDIS_OK
                && written == 10,
        );
        t.check(
            aldis_spp_idle(
                &raw const cfg,
                bb(9),
                bb(1),
                packet.as_ptr(),
                bb(2),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_spp_octet_string_encode(
                &raw const cfg,
                bb(ALDIS_SPP_TELEMETRY),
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
            ) == ALDIS_OK
                && next == 0,
        );
        t.check(
            aldis_spp_sequence_count_next(bb(16_383), &raw mut next, &raw mut det) == ALDIS_OK
                && next == 0,
        );
        t.check(aldis_spp_config_check(&raw const cfg, &raw mut det) == ALDIS_OK);
        // The packet has a secondary header (flag 1): one opaque octet.
        let layout = aldis_spp_secondary_layout_t {
            kind: ALDIS_SPP_SECONDARY_OPAQUE,
            opaque_len: bb(1),
            ..absent_layout()
        };
        let mut split = aldis_spp_split_t::default();
        t.check(
            aldis_spp_split(
                packet.as_ptr(),
                bb(10),
                bb(ALDIS_MODE_LENIENT),
                &raw const layout,
                &raw mut split,
                &raw mut det,
            ) == ALDIS_OK
                && split.user_data.len == 3
                && split.user_data.offset == 7,
        );
    }
}

/// Storage for one OID generator, as a C caller declares it (CABI-031).
const fn oid_storage() -> aldis_oid_generator_t {
    aldis_oid_generator_t {
        words: [0; ALDIS_OID_GENERATOR_WORDS],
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
    let mut tracker_storage = aldis_spp_tracker_t {
        words: [0; ALDIS_SPP_TRACKER_WORDS],
    };
    let h = &raw mut tracker_storage;
    let cfg = aldis_spp_tracker_config_t { capacity: bb(2) };
    let mut tracked = aldis_spp_tracked_t::default();
    let (mut flag, mut count, mut len) = (false, 0_u16, 0_usize);
    // SAFETY: the storage is a live local of the published type, and the handle is a pointer
    // to it; every other pointer is to a live local.
    unsafe {
        t.check(aldis_spp_tracker_init(h, &raw const cfg, &raw mut det) == ALDIS_OK);
        t.check(
            aldis_spp_tracker_track(h, bb(5), bb(1), &raw mut tracked, &raw mut det) == ALDIS_OK,
        );
        t.check(
            aldis_spp_tracker_track(h, bb(5), bb(4), &raw mut tracked, &raw mut det) == ALDIS_OK
                && tracked.missing == 2,
        );
        t.check(
            aldis_spp_tracker_last(h, bb(5), &raw mut flag, &raw mut count, &raw mut det)
                == ALDIS_OK
                && flag
                && count == 4,
        );
        t.check(aldis_spp_tracker_len(h, &raw mut len, &raw mut det) == ALDIS_OK && len == 1);
        t.check(
            aldis_spp_tracker_forget(h, bb(5), &raw mut flag, &raw mut det) == ALDIS_OK && flag,
        );
        aldis_spp_tracker_deinit(h);
        t.check(aldis_spp_tracker_len(h, &raw mut len, &raw mut det) == ALDIS_ERR_INVALID_HANDLE);
    }
    let spp = spp_cfg();
    let seg_cfg = aldis_spp_segmenter_config_t {
        packet_type: ALDIS_SPP_TELEMETRY,
        apid: bb(9),
        max_user_len: bb(2),
    };
    let sdu = bb([1_u8, 2, 3]);
    let mut seg_storage = aldis_spp_segmenter_t {
        words: [0; ALDIS_SPP_SEGMENTER_WORDS],
    };
    let seg = &raw mut seg_storage;
    let mut ra_storage = aldis_spp_reassembler_t {
        words: [0; ALDIS_SPP_REASSEMBLER_WORDS],
    };
    let ra = &raw mut ra_storage;
    let layout = absent_layout();
    let mut buf = [0_u8; 8];
    let mut out = [0_u8; 16];
    let mut outcome = aldis_spp_reassembly_t::default();
    let (mut written, mut next, mut remaining) = (0_usize, 0_u16, 0_usize);
    // SAFETY: as above.
    unsafe {
        t.check(
            aldis_spp_segmenter_init(
                seg,
                &raw const spp,
                &raw const seg_cfg,
                sdu.as_ptr(),
                bb(3),
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(aldis_spp_reassembler_init(ra, bb(9), &raw mut det) == ALDIS_OK);
        for _ in 0..2 {
            t.check(
                aldis_spp_segmenter_next(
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
                ) == ALDIS_OK,
            );
            t.check(
                aldis_spp_reassembler_push(
                    ra,
                    out.as_ptr(),
                    written,
                    bb(ALDIS_MODE_STRICT),
                    &raw const layout,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &raw mut outcome,
                    &raw mut det,
                ) == ALDIS_OK,
            );
        }
        t.check(outcome.sdu_len == 3 && buf.get(..3) == Some(&[1, 2, 3][..]));
        t.check(
            aldis_spp_segmenter_remaining(seg, &raw mut remaining, &raw mut det) == ALDIS_OK
                && remaining == 0,
        );
        t.check(
            aldis_spp_reassembler_is_assembling(ra, &raw mut flag, &raw mut det) == ALDIS_OK
                && !flag,
        );
        t.check(aldis_spp_reassembler_reset(ra, &raw mut det) == ALDIS_OK);
        aldis_spp_segmenter_deinit(seg);
        aldis_spp_reassembler_deinit(ra);
        t.check(aldis_spp_reassembler_reset(ra, &raw mut det) == ALDIS_ERR_INVALID_HANDLE);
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
    let mut decoded = aldis_time_decoded_t::default();
    let mut out = [0_u8; 40];
    let mut written = 0_usize;
    let cuc_format = format(ALDIS_TIME_CUC);
    let options = aldis_time_ascii_options_t {
        max_fraction_digits: bb(12),
    };
    let text = bb(*b"2021-05-01T17:20:43.5Z");
    // SAFETY: every pointer is to a live local; lengths are those of the buffers.
    unsafe {
        t.check(
            aldis_time_decode(
                cuc.as_ptr(),
                bb(4),
                bb(ALDIS_MODE_STRICT),
                &raw mut decoded,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(decoded.value.coarse == 0x0102 && decoded.len == 4);
        t.check(
            aldis_time_decode_implicit(
                cuc.as_ptr().add(1),
                bb(3),
                &raw const cuc_format,
                bb(ALDIS_MODE_STRICT),
                &raw mut decoded,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_time_encode(
                &raw const decoded.format,
                &raw const decoded.value,
                bb(1),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == ALDIS_OK
                && out.get(..4) == Some(&cuc[..]),
        );
        let mut pfield = aldis_time_pfield_t::default();
        t.check(
            aldis_time_pfield_parse(cuc.as_ptr(), bb(4), &raw mut pfield, &raw mut det) == ALDIS_OK
                && pfield.len == 1,
        );
        t.check(
            aldis_time_format_pfield(
                &raw const cuc_format,
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == ALDIS_OK
                && written == 1,
        );
        t.check(
            aldis_time_format_t_len(&raw const cuc_format, &raw mut written, &raw mut det)
                == ALDIS_OK
                && written == 3,
        );
        let (mut seconds, mut nanos) = (0_u64, 0_u32);
        t.check(
            aldis_time_cuc_to_ns(
                &raw const decoded.value,
                &raw mut seconds,
                &raw mut nanos,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(seconds == 0x0102 && nanos == 500_000_000);
        let mut value = aldis_time_value_t::default();
        t.check(
            aldis_time_cuc_from_ns(
                &raw const cuc_format,
                bb(3),
                bb(500_000_000),
                &raw mut value,
                &raw mut det,
            ) == ALDIS_OK
                && value.fine[0] == 0x80,
        );
        let mut ascii = aldis_time_ascii_t::default();
        t.check(
            aldis_time_ascii_parse(
                text.as_ptr(),
                text.len(),
                &raw const options,
                &raw mut ascii,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_time_ascii_format(
                &raw const ascii,
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(out.get(..written) == Some(&text[..]));
        t.check(
            aldis_time_ascii_encoded_len(&raw const ascii, &raw mut written, &raw mut det)
                == ALDIS_OK
                && written == text.len(),
        );
        let mut subset = aldis_time_ascii_subset_t::default();
        t.check(
            aldis_time_ascii_subset_parse(
                text.as_ptr(),
                bb(10),
                &raw const options,
                &raw mut subset,
                &raw mut det,
            ) == ALDIS_OK,
        );
        let from = aldis_time_instant_t {
            format: format(ALDIS_TIME_ASCII),
            ascii,
            ..aldis_time_instant_t::default()
        };
        let cfg = aldis_time_convert_config_t {
            to: aldis_time_format_t {
                subms: bb(1),
                ..format(ALDIS_TIME_CDS)
            },
            ..aldis_time_convert_config_t::default()
        };
        let mut converted = aldis_time_instant_t::default();
        t.check(
            aldis_time_convert(
                &raw const from,
                &raw const cfg,
                &raw mut converted,
                &raw mut det,
            ) == ALDIS_OK,
        );
        let ccs = aldis_time_convert_config_t {
            to: aldis_time_format_t {
                subsecond_octets: bb(1),
                ..format(ALDIS_TIME_CCS)
            },
            ..cfg
        };
        t.check(
            aldis_time_convert(
                &raw const converted,
                &raw const ccs,
                &raw mut converted,
                &raw mut det,
            ) == ALDIS_OK,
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
    let cfg = aldis_epp_config_t {
        min_data_len: 0,
        max_data_len: bb(64),
        valid_epis: bb(0xFF),
        valid_extended_epis: bb(0xFFFF),
    };
    let fields = aldis_epp_fields_t {
        epi: bb(2),
        epi_extension: 0,
        user_defined: 0,
    };
    let data = bb([1_u8, 2, 3]);
    let mut out = [0_u8; 16];
    let (mut written, mut total) = (0_usize, 0_u32);
    let mut view = aldis_epp_packet_t::default();
    // SAFETY: every pointer is to a live local; lengths are those of the buffers.
    unsafe {
        t.check(
            aldis_epp_encode(
                &raw const cfg,
                &raw const fields,
                bb(ALDIS_EPP_HEADER_AUTO),
                data.as_ptr(),
                bb(3),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == ALDIS_OK
                && written == 5,
        );
        t.check(
            aldis_epp_decode(
                out.as_ptr(),
                written,
                bb(ALDIS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK
                && view.data.len == 3,
        );
        t.check(
            aldis_epp_peek_length(out.as_ptr(), bb(2), &raw mut written, &raw mut det) == ALDIS_OK
                && written == 5,
        );
        t.check(
            aldis_epp_validate(
                out.as_ptr(),
                written,
                bb(ALDIS_MODE_STRICT),
                &raw const cfg,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(aldis_epp_check(&raw const cfg, bb(2), bb(0), 0, bb(3), &raw mut det) == ALDIS_OK);
        t.check(
            aldis_epp_header_encode(
                &raw const cfg,
                &raw const fields,
                bb(8),
                bb(3),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut total,
                &raw mut det,
            ) == ALDIS_OK
                && total == 11,
        );
        t.check(
            aldis_epp_idle(
                bb(4),
                bb(0x55),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_epp_idle_header(
                bb(300),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written,
                &raw mut total,
                &raw mut det,
            ) == ALDIS_OK
                && written == 4,
        );
        t.check(aldis_epp_config_check(&raw const cfg, &raw mut det) == ALDIS_OK);
    }
}

/// The C ABI of `aldis-core`: the CRC-16, the OCF, and the OID generator in caller storage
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
        t.check(aldis_abi_version() == ALDIS_ABI_VERSION);
        t.check(
            aldis_crc16(check_string.as_ptr(), bb(9), &raw mut crc, &raw mut det) == ALDIS_OK
                && crc == 0x29B1,
        );
        t.check(
            aldis_ocf_classify(ocf.as_ptr(), bb(4), &raw mut report, &raw mut det) == ALDIS_OK
                && report == ALDIS_OCF_SDLS_FSR,
        );
        t.check(
            aldis_ocf_check(ocf.as_ptr(), bb(4), bb(ALDIS_OCF_CLCW), &raw mut det)
                == ALDIS_ERR_INVALID_FIELD
                && det.expected == 0
                && det.found == 1,
        );
        t.check(aldis_oid_generator_init(fib, bb(ALDIS_OID_FIBONACCI), &raw mut det) == ALDIS_OK);
        t.check(aldis_oid_generator_init(gal, bb(ALDIS_OID_GALOIS), &raw mut det) == ALDIS_OK);
        t.check(aldis_oid_generator_fill(fib, a.as_mut_ptr(), bb(6), &raw mut det) == ALDIS_OK);
        t.check(aldis_oid_generator_fill(gal, b.as_mut_ptr(), bb(6), &raw mut det) == ALDIS_OK);
        t.check(a == b && a == [0xFF, 0xFF, 0xFF, 0xFF, 0x6D, 0xB6]);
        aldis_oid_generator_deinit(fib);
        aldis_oid_generator_deinit(gal);
        t.check(
            aldis_oid_generator_fill(fib, a.as_mut_ptr(), bb(6), &raw mut det)
                == ALDIS_ERR_INVALID_HANDLE,
        );
    }
}

// ---------------------------------------------------------------- AOS (WP-4 module 8)

/// A 40-octet AOS master channel with the FHEC, a 4-octet Insert Zone, and an FECF on SCID
/// 0x0AB: VC 0 carries `M_PDUs` with an OCF and SDLS 2/1, VC 1 `B_PDUs` (732.0 §5; M2 plan D14).
const fn aos_channels() -> (aldis_aos_mc_config_t, [aldis_aos_vc_config_t; 2]) {
    let mc = aldis_aos_mc_config_t {
        scid: bb(0x0AB),
        pc: aldis_aos_config_t {
            fhec: bb(1),
            fecf: bb(1),
            edition: bb(ALDIS_AOS_EDITION_ISSUE5),
            frame_len: bb(40),
            insert_zone_len: bb(4),
        },
    };
    let vc = aldis_aos_vc_config_t {
        vcid: 0,
        content: bb(ALDIS_AOS_CONTENT_MPDU),
        ocf: bb(1),
        security_header_len: bb(2),
        security_trailer_len: bb(1),
    };
    let bpdu = aldis_aos_vc_config_t {
        vcid: 1,
        content: bb(ALDIS_AOS_CONTENT_BPDU),
        ocf: 0,
        security_header_len: 0,
        security_trailer_len: 0,
    };
    (mc, [vc, bpdu])
}

/// The C ABI of `aldis-aos` (AOS-001…AOS-019; M2 plan D14).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn aos(t: &mut Tally) {
    let (mc, vcs) = aos_channels();
    let mut det = detail();
    let fields = aldis_aos_fields_t {
        vcid: bb(0),
        vc_frame_count: bb(0x12_3456),
        replay_flag: bb(1),
        cycle_use_flag: bb(1),
        cycle: bb(9),
        pointer: bb(ALDIS_AOS_POINTER_STARTS_AT),
        pointer_value: bb(3),
    };
    let (iz, sh, zone, st, ocf) = (
        [0x11_u8; 4],
        [0xA5_u8; 2],
        [0xD0_u8; 17],
        [0x5A_u8; 1],
        [0x01_u8, 0, 0, 0],
    );
    let content = aldis_aos_content_t {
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
    let mut view = aldis_aos_frame_t::default();
    let mut header = aldis_aos_header_t::default();
    let mut corrected = aldis_aos_corrected_header_t::default();
    let mut pdu = aldis_aos_pdu_t::default();
    let mut fhec = 0_u16;
    let mut n = 0_usize;
    let mut oid_store = oid_storage();
    let oid = &raw mut oid_store;
    let mut table_store = aldis_aos_table_t {
        words: [0; ALDIS_AOS_TABLE_WORDS],
    };
    let table = &raw mut table_store;
    // SAFETY: every pointer is to a live local; lengths are those of the buffers; `oid` and
    // `table` point to caller-provided storage.
    unsafe {
        t.check(aldis_aos_config_check(&raw const mc.pc, &raw mut det) == ALDIS_OK);
        t.check(
            aldis_aos_table_init(table, &raw const mc, vcs.as_ptr(), bb(2), &raw mut det)
                == ALDIS_OK,
        );
        t.check(
            aldis_aos_encode(
                table,
                &raw const fields,
                &raw const content,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 40,
        );
        two = frame;
        t.check(
            aldis_aos_fhec_encode(frame.as_ptr(), bb(6), &raw mut fhec, &raw mut det) == ALDIS_OK
                && fhec.to_be_bytes() == [frame[6], frame[7]],
        );
        two[0] ^= bb(0x10);
        t.check(
            aldis_aos_fhec_decode(two.as_ptr(), bb(8), &raw mut corrected, &raw mut det)
                == ALDIS_OK
                && corrected.corrected_symbols == 1,
        );
        t.check(
            aldis_aos_peek_length(
                frame.as_ptr(),
                bb(1),
                &raw const mc.pc,
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 40,
        );
        t.check(
            aldis_aos_header_decode(
                frame.as_ptr(),
                bb(7),
                &raw const mc.pc,
                &raw mut header,
                &raw mut det,
            ) == ALDIS_ERR_INCOMPLETE
                && det.needed == 8,
        );
        t.check(
            aldis_aos_header_decode(
                two.as_ptr(),
                bb(8),
                &raw const mc.pc,
                &raw mut header,
                &raw mut det,
            ) == ALDIS_OK
                && header.scid == 0x0AB
                && header.corrected_symbols == 1,
        );
        t.check(
            aldis_aos_decode(
                two.as_ptr(),
                bb(40),
                table,
                bb(ALDIS_MODE_LENIENT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK
                && view.pdu.pointer == ALDIS_AOS_POINTER_STARTS_AT
                && view.layout.zone.len == 17,
        );
        let mut found = 1_u32;
        t.check(
            aldis_aos_validate(
                two.as_ptr(),
                bb(40),
                table,
                bb(ALDIS_MODE_LENIENT),
                &raw mut found,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_aos_mpdu_decode(
                frame.as_ptr().wrapping_add(14),
                bb(19),
                bb(ALDIS_AOS_EDITION_ISSUE5),
                bb(ALDIS_MODE_STRICT),
                &raw mut pdu,
                &raw mut det,
            ) == ALDIS_OK
                && pdu.pointer_value == 3,
        );
        t.check(
            aldis_aos_bpdu_decode(
                [0x00_u8, 0x08, 0xFF, 0x80].as_ptr(),
                bb(4),
                bb(ALDIS_MODE_STRICT),
                &raw mut pdu,
                &raw mut det,
            ) == ALDIS_OK
                && pdu.pointer == ALDIS_AOS_POINTER_VALID_BITS
                && pdu.pointer_value == 9,
        );
        t.check(aldis_oid_generator_init(oid, bb(ALDIS_OID_GALOIS), &raw mut det) == ALDIS_OK);
        let idle = aldis_aos_fields_t {
            vcid: bb(ALDIS_AOS_OID_VCID),
            pointer: bb(ALDIS_AOS_POINTER_NONE),
            ..fields
        };
        let idle_content = aldis_aos_content_t {
            insert_zone: iz.as_ptr(),
            insert_zone_len: bb(4),
            ..aldis_aos_content_t::default()
        };
        t.check(
            aldis_aos_encode_oid(
                table,
                &raw const idle,
                &raw const idle_content,
                oid,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 40
                && frame.get(12..16) == Some(&[0xFF; 4][..]),
        );
        aldis_oid_generator_deinit(oid);
        t.check(aldis_oid_generator_init(oid, bb(ALDIS_OID_FIBONACCI), &raw mut det) == ALDIS_OK);
        t.check(
            aldis_aos_encode_oid(
                table,
                &raw const idle,
                &raw const idle_content,
                oid,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 40
                && two.get(12..16) == Some(&[0xFF; 4][..]),
        );
        aldis_oid_generator_deinit(oid);
        aldis_aos_table_deinit(table);
    }
}

/// A 32-octet TM master channel with an FECF on SCID 0x0AB: VC 0 carries packets with SDLS 2/1,
/// VC 1 `VCA_SDUs` (132.0 §5; M2 plan D14).
const fn tm_channels() -> (aldis_tm_mc_config_t, [aldis_tm_vc_config_t; 2]) {
    let mc = aldis_tm_mc_config_t {
        scid: bb(0x0AB),
        fsh_len: 0,
        ocf: 0,
        pc: aldis_tm_config_t {
            fecf: bb(1),
            frame_len: bb(32),
        },
    };
    let vc = aldis_tm_vc_config_t {
        vcid: 0,
        content: ALDIS_TM_CONTENT_PACKETS,
        fsh_len: 0,
        ocf: 0,
        security_header_len: bb(2),
        security_trailer_len: bb(1),
    };
    let vca = aldis_tm_vc_config_t {
        vcid: 1,
        content: ALDIS_TM_CONTENT_VCA_SDU,
        security_header_len: 0,
        security_trailer_len: 0,
        ..vc
    };
    (mc, [vc, vca])
}

/// The C ABI of `aldis-tm` (TM-001…TM-011; M2 plan D14).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn tm(t: &mut Tally) {
    let (mc, vcs) = tm_channels();
    let mut det = detail();
    let fields = aldis_tm_fields_t {
        vcid: bb(0),
        pointer: ALDIS_TM_POINTER_STARTS_AT,
        packet_offset: bb(3),
        ..aldis_tm_fields_t::default()
    };
    let (sh, data, st) = ([0xA5_u8; 2], [0xD0_u8; 21], [0x5A_u8; 1]);
    let content = aldis_tm_content_t {
        security_header: sh.as_ptr(),
        security_header_len: bb(2),
        data: data.as_ptr(),
        data_len: bb(21),
        security_trailer: st.as_ptr(),
        security_trailer_len: bb(1),
        ..aldis_tm_content_t::default()
    };
    let mut frame = [0_u8; 32];
    let mut two = [0_u8; 32];
    let mut view = aldis_tm_frame_t::default();
    let mut header = aldis_tm_header_t::default();
    let mut n = 0_usize;
    let mut oid_store = oid_storage();
    let oid = &raw mut oid_store;
    let mut table_store = aldis_tm_table_t {
        words: [0; ALDIS_TM_TABLE_WORDS],
    };
    let table = &raw mut table_store;
    // SAFETY: every pointer is to a live local; lengths are those of the buffers; `oid` and
    // `table` point to caller-provided storage.
    unsafe {
        t.check(aldis_tm_config_check(&raw const mc.pc, &raw mut det) == ALDIS_OK);
        t.check(
            aldis_tm_table_init(table, &raw const mc, vcs.as_ptr(), bb(2), &raw mut det)
                == ALDIS_OK,
        );
        t.check(
            aldis_tm_encode(
                table,
                &raw const fields,
                &raw const content,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 32,
        );
        t.check(
            aldis_tm_peek_length(
                frame.as_ptr(),
                bb(1),
                &raw const mc.pc,
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 32,
        );
        t.check(
            aldis_tm_header_decode(frame.as_ptr(), bb(5), &raw mut header, &raw mut det)
                == ALDIS_ERR_INCOMPLETE
                && det.needed == 6,
        );
        t.check(
            aldis_tm_header_decode(frame.as_ptr(), bb(6), &raw mut header, &raw mut det)
                == ALDIS_OK
                && header.scid == 0x0AB,
        );
        t.check(
            aldis_tm_decode(
                frame.as_ptr(),
                bb(32),
                &raw const mc.pc,
                bb(ALDIS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK
                && view.layout.data.len == 24,
        );
        t.check(
            aldis_tm_decode_with(
                frame.as_ptr(),
                bb(32),
                table,
                bb(ALDIS_MODE_LENIENT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK
                && view.layout.data.len == 21
                && view.pointer == ALDIS_TM_POINTER_STARTS_AT,
        );
        frame[10] ^= bb(1);
        t.check(
            aldis_tm_decode_unchecked(
                frame.as_ptr(),
                bb(32),
                &raw const mc.pc,
                bb(ALDIS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_tm_decode_unchecked_with(
                frame.as_ptr(),
                bb(32),
                table,
                bb(ALDIS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK
                && view.has_fecf,
        );
        frame[10] ^= bb(1);
        let mut found = 0_u32;
        t.check(
            aldis_tm_validate(
                frame.as_ptr(),
                bb(32),
                table,
                bb(ALDIS_MODE_STRICT),
                &raw mut found,
                &raw mut det,
            ) == ALDIS_OK,
        );
        aldis_tm_table_deinit(table);
        // An OID frame needs a VC without SDLS (132.0 §6.4.6.2): VC 2 has none.
        let oid_vcs = [
            vcs[0],
            vcs[1],
            aldis_tm_vc_config_t {
                vcid: 2,
                security_header_len: 0,
                security_trailer_len: 0,
                ..vcs[0]
            },
        ];
        t.check(
            aldis_tm_table_init(table, &raw const mc, oid_vcs.as_ptr(), bb(3), &raw mut det)
                == ALDIS_OK,
        );
        t.check(aldis_oid_generator_init(oid, bb(ALDIS_OID_FIBONACCI), &raw mut det) == ALDIS_OK);
        let idle_content = aldis_tm_content_t::default();
        t.check(
            aldis_tm_encode_oid(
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
            ) == ALDIS_OK
                && n == 32
                && frame.get(6..10) == Some(&[0xFF; 4][..]),
        );
        aldis_oid_generator_deinit(oid);
        t.check(aldis_oid_generator_init(oid, bb(ALDIS_OID_GALOIS), &raw mut det) == ALDIS_OK);
        t.check(
            aldis_tm_encode_oid(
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
            ) == ALDIS_OK
                && n == 32
                && two.get(6..10) == Some(&[0xFF; 4][..]),
        );
        aldis_oid_generator_deinit(oid);
        aldis_tm_table_deinit(table);
    }
}

// ---------------------------------------------------------------- TC (M2 WP-3 module 8)

/// A TC master channel of SCID 0x155 with frames of at most 64 octets and an FECF: VC 1 without
/// SDLS, VC 2 with Segment Headers, whose MAP 9 has SDLS 3/1 (232.0 §5; M2 plan D14).
const fn tc_channels() -> (
    aldis_ffi::tc::aldis_tc_mc_config_t,
    [aldis_ffi::tc::aldis_tc_vc_config_t; 2],
    [aldis_ffi::tc::aldis_tc_map_config_t; 1],
) {
    use aldis_ffi::tc::{
        aldis_tc_config_t, aldis_tc_map_config_t, aldis_tc_mc_config_t, aldis_tc_vc_config_t,
    };
    let mc = aldis_tc_mc_config_t {
        scid: bb(0x155),
        pc: aldis_tc_config_t {
            fecf: bb(1),
            max_frame_len: bb(64),
        },
    };
    let plain = aldis_tc_vc_config_t {
        vcid: bb(1),
        segment_header: 0,
        security_header_len: 0,
        security_trailer_len: 0,
        max_frame_len: bb(64),
    };
    let segmented = aldis_tc_vc_config_t {
        vcid: bb(2),
        segment_header: bb(1),
        ..plain
    };
    let map = aldis_tc_map_config_t {
        vcid: bb(2),
        map_id: bb(9),
        security_header_len: bb(3),
        security_trailer_len: bb(1),
    };
    (mc, [plain, segmented], [map])
}

/// The C ABI of `aldis-tc` and the CLCW (TC-001…TC-031; M2 plan D14).
#[expect(
    unsafe_code,
    clippy::multiple_unsafe_ops_per_block,
    reason = "calls the C ABI with valid pointers"
)]
#[expect(clippy::too_many_lines, reason = "one call per exported function")]
fn tc(t: &mut Tally) {
    use aldis_ffi::error::ALDIS_ERR_RESERVED_VALUE;
    use aldis_ffi::tc::{
        ALDIS_TC_CONTROL_SET_VR, ALDIS_TC_DISCARD_FECF_MISMATCH, ALDIS_TC_DISCARD_FILL,
        ALDIS_TC_FRAME_AD, ALDIS_TC_FRAME_BC, ALDIS_TC_SEQ_UNSEGMENTED, ALDIS_TC_STREAM_ACCEPTED,
        ALDIS_TC_STREAM_DISCARDED, ALDIS_TC_TABLE_WORDS, aldis_clcw_decode, aldis_clcw_encode,
        aldis_clcw_t, aldis_tc_config_check, aldis_tc_content_t, aldis_tc_control_decode,
        aldis_tc_control_encode, aldis_tc_control_t, aldis_tc_decode, aldis_tc_encode,
        aldis_tc_fields_t, aldis_tc_frame_t, aldis_tc_header_decode, aldis_tc_header_t,
        aldis_tc_peek_length, aldis_tc_stream_item_t, aldis_tc_stream_next, aldis_tc_table_deinit,
        aldis_tc_table_init, aldis_tc_table_t,
    };
    let (mc, vcs, maps) = tc_channels();
    let mut det = detail();
    let ad = aldis_tc_fields_t {
        frame_type: bb(ALDIS_TC_FRAME_AD),
        scid: bb(0x155),
        vcid: bb(1),
        sequence_number: bb(4),
        ..aldis_tc_fields_t::default()
    };
    let seg = aldis_tc_fields_t {
        vcid: bb(2),
        segment_header: bb(1),
        sequence_flags: bb(ALDIS_TC_SEQ_UNSEGMENTED),
        map_id: bb(9),
        ..ad
    };
    let set_vr = aldis_tc_control_t {
        command: bb(ALDIS_TC_CONTROL_SET_VR),
        set_vr_value: bb(7),
    };
    let bc = aldis_tc_fields_t {
        frame_type: bb(ALDIS_TC_FRAME_BC),
        ..ad
    };
    let user = [1_u8, 2, 3];
    let content = aldis_tc_content_t {
        user_data: user.as_ptr(),
        user_data_len: bb(3),
        ..aldis_tc_content_t::default()
    };
    let one = aldis_tc_content_t {
        user_data: user.as_ptr(),
        user_data_len: bb(1),
        ..aldis_tc_content_t::default()
    };
    let command = aldis_tc_content_t {
        control: set_vr,
        ..aldis_tc_content_t::default()
    };
    // The AD frame of `tc/ad.json` followed by two octets of fill, in one data unit.
    let mut unit = [0x55_u8; 12];
    let mut two = [0_u8; 16];
    let mut view = aldis_tc_frame_t::default();
    let mut header = aldis_tc_header_t::default();
    let mut control = aldis_tc_control_t::default();
    let mut clcw = aldis_clcw_t::default();
    let (mut n, mut word, mut anomalies) = (0_usize, 0_u32, 0_u32);
    let mut octets = [0_u8; 3];
    let mut table_store = aldis_tc_table_t {
        words: [0; ALDIS_TC_TABLE_WORDS],
    };
    let table = &raw mut table_store;
    // SAFETY: every pointer is to a live local; lengths are those of the buffers; `table` points
    // to caller-provided storage.
    unsafe {
        t.check(aldis_tc_config_check(&raw const mc.pc, &raw mut det) == ALDIS_OK);
        t.check(
            aldis_tc_table_init(
                table,
                &raw const mc,
                vcs.as_ptr(),
                bb(2),
                maps.as_ptr(),
                bb(1),
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_tc_encode(
                table,
                &raw const ad,
                &raw const content,
                unit.as_mut_ptr(),
                unit.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 10
                && unit.get(8..10) == Some(&[0xE0, 0xC0][..]),
        );
        t.check(
            aldis_tc_encode(
                table,
                &raw const bc,
                &raw const command,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 10,
        );
        t.check(
            aldis_tc_encode(
                table,
                &raw const seg,
                &raw const one,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 13,
        );
        t.check(
            aldis_tc_peek_length(unit.as_ptr(), bb(5), &raw mut n, &raw mut det) == ALDIS_OK
                && n == 10,
        );
        t.check(
            aldis_tc_header_decode(unit.as_ptr(), bb(5), &raw mut header, &raw mut det) == ALDIS_OK
                && header.scid == 0x155
                && header.sequence_number == 4,
        );
        t.check(
            aldis_tc_decode(
                two.as_ptr(),
                bb(13),
                table,
                bb(ALDIS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK
                && view.has_segment_header
                && view.layout.security_header.len == 3,
        );
        let mut s_offset = bb(0);
        let mut s_item = aldis_tc_stream_item_t::default();
        t.check(
            aldis_tc_stream_next(
                unit.as_ptr(),
                unit.len(),
                &raw mut s_offset,
                table,
                usize::MAX,
                bb(ALDIS_MODE_STRICT),
                &raw mut s_item,
                &raw mut det,
            ) == ALDIS_OK
                && s_item.kind == ALDIS_TC_STREAM_ACCEPTED
                && s_item.range.len == 10
                && s_offset == 10,
        );
        unit[7] ^= bb(1);
        s_offset = bb(0);
        t.check(
            aldis_tc_stream_next(
                unit.as_ptr(),
                unit.len(),
                &raw mut s_offset,
                table,
                usize::MAX,
                bb(ALDIS_MODE_STRICT),
                &raw mut s_item,
                &raw mut det,
            ) == ALDIS_OK
                && s_item.kind == ALDIS_TC_STREAM_DISCARDED
                && s_item.discard_reason == ALDIS_TC_DISCARD_FECF_MISMATCH
                && s_offset == 10,
        );
        t.check(
            aldis_tc_stream_next(
                unit.as_ptr(),
                unit.len(),
                &raw mut s_offset,
                table,
                usize::MAX,
                bb(ALDIS_MODE_STRICT),
                &raw mut s_item,
                &raw mut det,
            ) == ALDIS_OK
                && s_item.kind == ALDIS_TC_STREAM_DISCARDED
                && s_item.discard_reason == ALDIS_TC_DISCARD_FILL
                && s_offset == 12,
        );
        aldis_tc_table_deinit(table);
        t.check(
            aldis_tc_control_encode(
                &raw const set_vr,
                octets.as_mut_ptr(),
                octets.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 3,
        );
        t.check(
            aldis_tc_control_decode(octets.as_ptr(), bb(3), &raw mut control, &raw mut det)
                == ALDIS_OK
                && control == set_vr,
        );
        t.check(
            aldis_tc_control_decode(octets.as_ptr(), bb(2), &raw mut control, &raw mut det)
                == ALDIS_ERR_RESERVED_VALUE,
        );
        t.check(
            aldis_clcw_decode(
                bb(0x0114_0C2A),
                bb(ALDIS_MODE_STRICT),
                &raw mut clcw,
                &raw mut anomalies,
                &raw mut det,
            ) == ALDIS_OK
                && clcw.vcid == 5
                && anomalies == 0,
        );
        t.check(
            aldis_clcw_encode(&raw const clcw, &raw mut word, &raw mut det) == ALDIS_OK
                && word == 0x0114_0C2A,
        );
    }
}

// ---- USLP (M2 WP-5 module 9)

/// USLP channels on SCID 0x155 (732.1 §5; M2 plan D14): a 64-octet variable-length physical
/// channel with an FECF, whose VC 4 has truncated frames of 12 octets and MAP 0; and a 32-octet
/// fixed-length one with VC 63 for OID frames.
fn uslp_channels() -> (
    aldis_uslp_config_t,
    aldis_uslp_vc_config_t,
    aldis_uslp_map_config_t,
    aldis_uslp_config_t,
    aldis_uslp_vc_config_t,
) {
    let pc = aldis_uslp_config_t {
        frame_type: ALDIS_USLP_FRAME_VARIABLE,
        fecf: bb(1),
        frame_len: bb(64),
        insert_zone_len: 0,
    };
    let vc = aldis_uslp_vc_config_t {
        scid: bb(0x155),
        vcid: bb(4),
        frame_type: ALDIS_USLP_FRAME_VARIABLE,
        truncated_frame_len: bb(12),
        ..aldis_uslp_vc_config_t::default()
    };
    let map = aldis_uslp_map_config_t {
        scid: bb(0x155),
        vcid: bb(4),
        ..aldis_uslp_map_config_t::default()
    };
    let fixed = aldis_uslp_config_t {
        frame_type: ALDIS_USLP_FRAME_FIXED,
        frame_len: bb(32),
        ..pc
    };
    let oid_vc = aldis_uslp_vc_config_t {
        vcid: ALDIS_USLP_OID_VCID,
        frame_type: ALDIS_USLP_FRAME_FIXED,
        truncated_frame_len: 0,
        ..vc
    };
    (pc, vc, map, fixed, oid_vc)
}

/// The C ABI of `aldis-uslp` (USLP-001…USLP-016; M2 plan D14).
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
    let vc3 = aldis_uslp_vc_config_t {
        vcid: bb(3),
        truncated_frame_len: 0,
        ..vc
    };
    let map3 = aldis_uslp_map_config_t { vcid: bb(3), ..map };
    let trunc_channel = aldis_uslp_channel_t {
        scid: bb(0x155),
        vcid: bb(4),
        ..aldis_uslp_channel_t::default()
    };
    let fields = aldis_uslp_fields_t {
        channel: aldis_uslp_channel_t {
            scid: bb(0x155),
            vcid: bb(3),
            ..aldis_uslp_channel_t::default()
        },
        kind: ALDIS_USLP_KIND_EXPEDITED,
        vcf_count: 0,
    };
    let tfdz = [0xD0_u8; 3];
    let content = aldis_uslp_content_t {
        tfdf: aldis_uslp_tfdf_t {
            rule: ALDIS_USLP_RULE_OCTET_STREAM,
            upid: ALDIS_USLP_UPID_OCTET_STREAM,
            pointer: 0,
        },
        tfdz: tfdz.as_ptr(),
        tfdz_len: bb(3),
        ..aldis_uslp_content_t::default()
    };
    let seven = [0x31_u8; 7];
    let truncated = aldis_uslp_content_t {
        tfdf: aldis_uslp_tfdf_t {
            rule: ALDIS_USLP_RULE_NO_SEGMENTATION,
            ..content.tfdf
        },
        tfdz: seven.as_ptr(),
        tfdz_len: bb(7),
        ..aldis_uslp_content_t::default()
    };
    let oid_fields = aldis_uslp_fields_t {
        channel: aldis_uslp_channel_t {
            vcid: ALDIS_USLP_OID_VCID,
            ..fields.channel
        },
        ..fields
    };
    let idle = aldis_uslp_content_t::default();
    let mut frame = [0_u8; 64];
    let mut two = [0_u8; 64];
    let mut view = aldis_uslp_frame_t::default();
    let mut n = 0_usize;
    let mut oid_store = oid_storage();
    let oid = &raw mut oid_store;
    let vcs = [vc, vc3];
    let map_list = [map, map3];
    let mut table_store = aldis_uslp_table_t {
        words: [0; ALDIS_USLP_TABLE_WORDS],
    };
    let table = &raw mut table_store;
    // SAFETY: every pointer is to a live local; lengths are those of the buffers; `oid` and
    // `table` point to caller-provided storage.
    unsafe {
        t.check(aldis_uslp_config_check(&raw const pc, &raw mut det) == ALDIS_OK);
        t.check(
            aldis_uslp_table_init(
                table,
                &raw const pc,
                vcs.as_ptr(),
                bb(2),
                map_list.as_ptr(),
                bb(2),
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_uslp_encode(
                table,
                &raw const fields,
                &raw const content,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 13,
        );
        t.check(
            aldis_uslp_encode(
                table,
                &raw const fields,
                &raw const content,
                two.as_mut_ptr(),
                two.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && two == frame,
        );
        t.check(
            aldis_uslp_peek_length(frame.as_ptr(), bb(6), table, &raw mut n, &raw mut det)
                == ALDIS_OK
                && n == 13,
        );
        t.check(
            aldis_uslp_decode(
                frame.as_ptr(),
                bb(13),
                table,
                bb(ALDIS_MODE_STRICT),
                &raw mut view,
                &raw mut det,
            ) == ALDIS_OK
                && view.layout.tfdz.len == 3
                && !view.truncated,
        );
        let mut us_offset = bb(0);
        let mut us_item = aldis_uslp_stream_item_t::default();
        t.check(
            aldis_uslp_stream_next(
                frame.as_ptr(),
                bb(13),
                &raw mut us_offset,
                table,
                usize::MAX,
                bb(ALDIS_MODE_STRICT),
                &raw mut us_item,
                &raw mut det,
            ) == ALDIS_OK
                && us_item.kind == ALDIS_USLP_STREAM_ACCEPTED
                && us_offset == 13,
        );
        t.check(
            aldis_uslp_encode_truncated(
                table,
                &raw const trunc_channel,
                &raw const truncated,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 12,
        );
        aldis_uslp_table_deinit(table);
        t.check(
            aldis_uslp_table_init(
                table,
                &raw const fixed,
                &raw const oid_vc,
                bb(1),
                null(),
                0,
                &raw mut det,
            ) == ALDIS_OK,
        );
        t.check(aldis_oid_generator_init(oid, bb(ALDIS_OID_GALOIS), &raw mut det) == ALDIS_OK);
        t.check(
            aldis_uslp_encode_oid(
                table,
                &raw const oid_fields,
                &raw const idle,
                oid,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut n,
                &raw mut det,
            ) == ALDIS_OK
                && n == 32
                && frame.get(10..14) == Some(&[0xFF; 4][..]),
        );
        aldis_oid_generator_deinit(oid);
        aldis_uslp_table_deinit(table);
    }
}

// ---- end USLP

/// Builds a frame input for `farm1_handle`.
const fn farm1_frame_in(wire: &[u8]) -> aldis_farm1_input_t {
    aldis_farm1_input_t {
        kind: ALDIS_FARM1_INPUT_FRAME,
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
    let mut storage = aldis_farm1_t {
        words: [0; ALDIS_FARM1_WORDS],
    };
    let h = &raw mut storage;
    let cfg = aldis_farm1_config_t {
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
    let release = aldis_farm1_input_t {
        kind: ALDIS_FARM1_INPUT_BUFFER_RELEASED,
        data: null(),
        data_len: 0,
        ..ad
    };
    let mut out = [0_u8; 8];
    let mut actions = aldis_farm1_actions_t::default();
    let mut status = aldis_farm1_status_t::default();
    // SAFETY: the storage is a live local of the published type, and the handle is a pointer to
    // it; every other pointer is to a live local, and the input's data to a live array.
    unsafe {
        t.check(aldis_farm1_init(h, &raw const cfg, &raw mut det) == ALDIS_OK);
        // A frame of another Virtual Channel is refused and changes nothing (COP-037).
        t.check(
            aldis_farm1_step(
                h,
                &raw const foreign,
                bb(0),
                out.as_mut_ptr(),
                out.len(),
                &raw mut actions,
                &raw mut det,
            ) == ALDIS_ERR_UNKNOWN_CHANNEL,
        );
        t.check(
            aldis_farm1_step(
                h,
                &raw const ad,
                bb(0),
                out.as_mut_ptr(),
                out.len(),
                &raw mut actions,
                &raw mut det,
            ) == ALDIS_OK
                && actions.count == 1
                && actions.items[0].kind == ALDIS_FARM1_ACTION_DELIVER
                && out[..3] == fdu,
        );
        t.check(
            aldis_farm1_step(
                h,
                &raw const release,
                bb(1),
                out.as_mut_ptr(),
                bb(0),
                &raw mut actions,
                &raw mut det,
            ) == ALDIS_OK
                && actions.count == 0,
        );
        // N(S) 5 is outside the window of 8: Discard and Lockout, with no octet to write.
        t.check(
            aldis_farm1_step(
                h,
                &raw const ahead,
                bb(2),
                out.as_mut_ptr(),
                bb(0),
                &raw mut actions,
                &raw mut det,
            ) == ALDIS_OK
                && actions.count == 2,
        );
        t.check(
            aldis_farm1_status(h, &raw mut status, &raw mut det) == ALDIS_OK
                && status.state == 3
                && status.v_r == 1,
        );
        aldis_farm1_deinit(h);
        t.check(aldis_farm1_status(h, &raw mut status, &raw mut det) == ALDIS_ERR_INVALID_HANDLE);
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
    let mut storage = aldis_fop1_t {
        words: [0; ALDIS_FOP1_WORDS],
    };
    let h = &raw mut storage;
    let cfg = aldis_fop1_config_t {
        protocol: ALDIS_FOP1_PROTOCOL_TC,
        scid: bb(42),
        vc_id: bb(1),
        fecf: 1,
        max_frame_len: bb(64),
        t1_initial_us: bb(1000),
        transmission_limit: 2,
        timeout_type: ALDIS_FOP1_TIMEOUT_TT0,
        sliding_window_k: bb(3),
        ad_repetitions: 1,
        bc_repetitions: 1,
        map_count: 0,
        map_ids: [0; 16],
    };
    let fdu = bb([0xDE_u8, 0xAD]);
    let base = aldis_fop1_input_t {
        kind: ALDIS_FOP1_INPUT_TIMEOUT,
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
    let initiate = aldis_fop1_input_t {
        kind: ALDIS_FOP1_INPUT_DIRECTIVE,
        directive: ALDIS_FOP1_DIRECTIVE_INITIATE_AD_WITHOUT_CLCW_CHECK,
        ..base
    };
    let request = aldis_fop1_input_t {
        kind: ALDIS_FOP1_INPUT_REQUEST_AD,
        data: fdu.as_ptr(),
        data_len: fdu.len(),
        ..base
    };
    let done = aldis_fop1_input_t {
        kind: ALDIS_FOP1_INPUT_TRANSMIT_DONE,
        frame_kind: ALDIS_FOP1_FRAME_AD,
        accepted: 1,
        ..base
    };
    let mut out = [0_u8; 64];
    let mut actions = aldis_fop1_actions_t::default();
    let mut status = aldis_fop1_status_t::default();
    let (mut armed, mut deadline) = (0_u8, 0_u64);
    let (out_ptr, actions_ptr, det_ptr) = (out.as_mut_ptr(), &raw mut actions, &raw mut det);
    // SAFETY: as for the FARM-1 handle.
    unsafe {
        t.check(aldis_fop1_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        let step = |input: &aldis_fop1_input_t, now: u64, cap: usize| {
            aldis_fop1_step(h, input, now, out_ptr, cap, actions_ptr, det_ptr)
        };
        t.check(step(&initiate, bb(1), 64) == ALDIS_OK);
        // A frame buffer too short for the frame fails and changes nothing; only while the Type-AD
        // Out flag is Ready is a frame built, so this comes before the request that is sent.
        t.check(step(&request, bb(2), bb(4)) == ALDIS_ERR_BUFFER_TOO_SMALL);
        t.check(step(&request, bb(2), 64) == ALDIS_OK);
        t.check(step(&done, bb(3), 64) == ALDIS_OK);
        t.check(
            aldis_fop1_next_deadline(h, &raw mut armed, &raw mut deadline, &raw mut det)
                == ALDIS_OK
                && armed == 1
                && deadline == 1002,
        );
        t.check(step(&base, bb(1002), 64) == ALDIS_OK);
        t.check(
            actions
                .items
                .get(..actions.count)
                .is_some_and(|list| list.iter().any(|a| a.kind == ALDIS_FOP1_ACTION_TRANSMIT)),
        );
        t.check(
            aldis_fop1_status(h, &raw mut status, &raw mut det) == ALDIS_OK
                && status.state == 1
                && status.sent_queue_len == 1,
        );
        aldis_fop1_deinit(h);
        t.check(aldis_fop1_status(h, &raw mut status, &raw mut det) == ALDIS_ERR_INVALID_HANDLE);
        // USLP FOP-1 target (DF-19, USLP-013): reuses `storage` in place.
        let mut uslp_cfg = aldis_fop1_config_t {
            protocol: ALDIS_FOP1_PROTOCOL_USLP,
            scid: bb(0x155),
            vc_id: bb(5),
            map_count: 1,
            ..cfg
        };
        uslp_cfg.map_ids[0] = bb(2);
        let uslp_req = aldis_fop1_input_t {
            map_id: bb(2),
            tfdf_rule: ALDIS_USLP_RULE_NO_SEGMENTATION,
            tfdf_upid: ALDIS_USLP_UPID_OCTET_STREAM,
            ..request
        };
        t.check(aldis_fop1_init(h, &raw const uslp_cfg, det_ptr) == ALDIS_OK);
        t.check(step(&initiate, bb(1), 64) == ALDIS_OK);
        t.check(step(&uslp_req, bb(2), 64) == ALDIS_OK);
        t.check(
            actions
                .items
                .get(..actions.count)
                .is_some_and(|list| list.iter().any(|a| a.kind == ALDIS_FOP1_ACTION_TRANSMIT)),
        );
        t.check(
            aldis_fop1_status(h, &raw mut status, &raw mut det) == ALDIS_OK
                && status.state == 1
                && status.sent_queue_len == 1,
        );
        aldis_fop1_deinit(h);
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
    let channel = |protocol, vc_id| aldis_link_channel_t {
        protocol,
        vc_id,
        aos_edition: 0,
        uslp_upid: 0,
        uslp_map: 0,
        uslp_qos: ALDIS_LINK_QOS_SEQUENCE_CONTROLLED,
    };
    let mut out = [0_u8; 64];
    let det_ptr = &raw mut det;

    // PacketGenerator, TM.
    let mut pg = aldis_packet_generator_t {
        words: [0; ALDIS_PACKET_GENERATOR_WORDS],
    };
    let h = &raw mut pg;
    let cfg = aldis_packet_generator_config_t {
        channel: channel(ALDIS_LINK_PROTOCOL_TM, bb(1)),
        field_len: bb(16),
        space_packets: 1,
        encapsulation_packets: 1,
        max_packet_len: 64,
        idle_policy: ALDIS_LINK_IDLE_POLICY_OID,
        idle_packet_kind: ALDIS_LINK_IDLE_PACKET_ENCAPSULATION,
        idle_pattern: 0,
        release_deadline_us: bb(500),
    };
    let packet = bb([
        0x00_u8, 0x05, 0xC0, 0x00, 0x00, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    ]);
    let submit = aldis_packet_generator_input_t {
        kind: ALDIS_PACKET_GENERATOR_INPUT_SUBMIT_PACKET,
        data: packet.as_ptr(),
        data_len: packet.len(),
        config: cfg,
    };
    let release = aldis_packet_generator_input_t {
        kind: ALDIS_PACKET_GENERATOR_INPUT_RELEASE,
        data: null(),
        data_len: 0,
        config: cfg,
    };
    let mut actions = aldis_packet_generator_actions_t::default();
    let mut status = aldis_packet_generator_status_t::default();
    let (mut armed, mut deadline) = (0_u8, 0_u64);
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(aldis_packet_generator_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        let a = &raw mut actions;
        t.check(
            aldis_packet_generator_step(
                h,
                &raw const submit,
                bb(1),
                out.as_mut_ptr(),
                64,
                a,
                det_ptr,
            ) == ALDIS_OK,
        );
        t.check(
            aldis_packet_generator_next_deadline(h, &raw mut armed, &raw mut deadline, det_ptr)
                == ALDIS_OK,
        );
        t.check(
            aldis_packet_generator_step(
                h,
                &raw const release,
                bb(2),
                out.as_mut_ptr(),
                64,
                a,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 1,
        );
        t.check(
            aldis_packet_generator_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.fields_out == 1,
        );
        aldis_packet_generator_deinit(h);
        t.check(
            aldis_packet_generator_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE,
        );
    }

    // AccessGenerator, TM.
    let mut ag = aldis_access_generator_t {
        words: [0; ALDIS_ACCESS_GENERATOR_WORDS],
    };
    let h = &raw mut ag;
    let cfg = aldis_access_generator_config_t {
        channel: channel(ALDIS_LINK_PROTOCOL_TM, bb(2)),
        field_len: bb(4),
        max_sdu_len: 0,
        idle_pattern: 0x55,
    };
    let sdu = bb([1_u8, 2, 3, 4]);
    let submit = aldis_access_generator_input_t {
        kind: ALDIS_ACCESS_GENERATOR_INPUT_SUBMIT_SDU,
        data: sdu.as_ptr(),
        data_len: sdu.len(),
        config: cfg,
    };
    let release = aldis_access_generator_input_t {
        kind: ALDIS_ACCESS_GENERATOR_INPUT_RELEASE,
        data: null(),
        data_len: 0,
        config: cfg,
    };
    let mut actions = aldis_access_generator_actions_t::default();
    let mut status = aldis_access_generator_status_t::default();
    // SAFETY: as above.
    unsafe {
        t.check(aldis_access_generator_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        let a = &raw mut actions;
        t.check(
            aldis_access_generator_step(h, &raw const submit, out.as_mut_ptr(), 64, a, det_ptr)
                == ALDIS_OK,
        );
        t.check(
            aldis_access_generator_step(h, &raw const release, out.as_mut_ptr(), 64, a, det_ptr)
                == ALDIS_OK
                && actions.count == 1,
        );
        t.check(
            aldis_access_generator_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.fields_out == 1,
        );
        aldis_access_generator_deinit(h);
        t.check(
            aldis_access_generator_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE,
        );
    }

    // BitstreamGenerator, AOS.
    let mut bg = aldis_bitstream_generator_t {
        words: [0; ALDIS_BITSTREAM_GENERATOR_WORDS],
    };
    let h = &raw mut bg;
    let cfg = aldis_bitstream_generator_config_t {
        channel: channel(ALDIS_LINK_PROTOCOL_AOS, bb(3)),
        field_len: bb(6),
        idle_pattern: 0,
    };
    let bits = bb([0x01_u8, 0x23, 0x45, 0x67]);
    let submit = aldis_bitstream_generator_input_t {
        kind: ALDIS_BITSTREAM_GENERATOR_INPUT_SUBMIT_BITS,
        data: bits.as_ptr(),
        data_len: bits.len(),
        bit_len: 32,
        config: cfg,
    };
    let release = aldis_bitstream_generator_input_t {
        kind: ALDIS_BITSTREAM_GENERATOR_INPUT_RELEASE,
        data: null(),
        data_len: 0,
        bit_len: 0,
        config: cfg,
    };
    let mut actions = aldis_bitstream_generator_actions_t::default();
    let mut status = aldis_bitstream_generator_status_t::default();
    // SAFETY: as above.
    unsafe {
        t.check(aldis_bitstream_generator_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        let a = &raw mut actions;
        t.check(
            aldis_bitstream_generator_step(h, &raw const submit, out.as_mut_ptr(), 64, a, det_ptr)
                == ALDIS_OK,
        );
        t.check(
            aldis_bitstream_generator_step(h, &raw const release, out.as_mut_ptr(), 64, a, det_ptr)
                == ALDIS_OK
                && actions.count == 1,
        );
        t.check(
            aldis_bitstream_generator_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.fields_out == 1,
        );
        aldis_bitstream_generator_deinit(h);
        t.check(
            aldis_bitstream_generator_status(h, &raw mut status, det_ptr)
                == ALDIS_ERR_INVALID_HANDLE,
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
    let mut pe = aldis_packet_extractor_t {
        words: [0; ALDIS_PACKET_EXTRACTOR_WORDS],
    };
    let h = &raw mut pe;
    let cfg = aldis_packet_extractor_config_t {
        channel: aldis_link_channel_t {
            protocol: ALDIS_LINK_PROTOCOL_TM,
            vc_id: 0,
            aos_edition: 0,
            uslp_upid: 0,
            uslp_map: 0,
            uslp_qos: ALDIS_LINK_QOS_SEQUENCE_CONTROLLED,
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
    let input = aldis_packet_extractor_input_t {
        kind: ALDIS_PACKET_EXTRACTOR_INPUT_DATA_FIELD,
        data: field.as_ptr(),
        data_len: field.len(),
        header_pointer_present: 1,
        header_pointer: 0,
        gap: 0,
        config: cfg,
    };
    let mut actions = aldis_packet_extractor_actions_t::default();
    let mut status = aldis_packet_extractor_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(aldis_packet_extractor_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        t.check(
            aldis_packet_extractor_step(
                h,
                &raw const input,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 1,
        );
        t.check(
            aldis_packet_extractor_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.packets_out == 1,
        );
        aldis_packet_extractor_deinit(h);
        t.check(
            aldis_packet_extractor_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE,
        );
    }

    // FrameReceiver, TM: a frame of 16 octets on VC 1 (132.0 §4.1.2), then a Frame Loss signal.
    let mut fr = aldis_frame_receiver_t {
        words: [0; ALDIS_FRAME_RECEIVER_WORDS],
    };
    let h = &raw mut fr;
    let mut cfg = aldis_frame_receiver_config_t {
        frame_len: bb(16),
        vc_count: 1,
        ..aldis_frame_receiver_config_t::default()
    };
    cfg.protocol = ALDIS_LINK_PROTOCOL_TM;
    cfg.vcs[0] = aldis_frame_receiver_vc_t {
        vc_id: 1,
        content: ALDIS_LINK_CONTENT_PACKETS,
        ..aldis_frame_receiver_vc_t::default()
    };
    let frame = bb([
        0x12_u8, 0x32, 0x00, 0x00, 0x18, 0x00, 0x00, 0x05, 0xC0, 0x00, 0x00, 0x09, 1, 2, 3, 4,
    ]);
    let frame_input = aldis_frame_receiver_input_t {
        kind: ALDIS_FRAME_RECEIVER_INPUT_FRAME,
        data: frame.as_ptr(),
        data_len: frame.len(),
        reason: 0,
        config: cfg,
    };
    let loss_input = aldis_frame_receiver_input_t {
        kind: ALDIS_FRAME_RECEIVER_INPUT_FRAME_LOSS,
        data: null(),
        data_len: 0,
        reason: 0,
        config: cfg,
    };
    let mut actions = aldis_frame_receiver_actions_t::default();
    let mut status = aldis_frame_receiver_status_t::default();
    // SAFETY: as above.
    unsafe {
        t.check(aldis_frame_receiver_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        let a = &raw mut actions;
        t.check(
            aldis_frame_receiver_step(h, &raw const frame_input, out.as_mut_ptr(), 64, a, det_ptr)
                == ALDIS_OK
                && actions.count == 1,
        );
        t.check(
            aldis_frame_receiver_step(h, &raw const loss_input, out.as_mut_ptr(), 64, a, det_ptr)
                == ALDIS_OK
                && actions.count == 1,
        );
        t.check(
            aldis_frame_receiver_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.frames_in == 1
                && status.frame_loss == 1,
        );
        aldis_frame_receiver_deinit(h);
        t.check(
            aldis_frame_receiver_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE,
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
    let mut mx = aldis_channel_mux_t {
        words: [0; ALDIS_CHANNEL_MUX_WORDS],
    };
    let h = &raw mut mx;
    let mut cfg = aldis_channel_mux_config_t {
        protocol: ALDIS_LINK_PROTOCOL_TM,
        scid: 165,
        frame_len: bb(24),
        fecf: 1,
        tm_oid_vc: 1,
        vc_count: 1,
        ..aldis_channel_mux_config_t::default()
    };
    cfg.vcs[0] = aldis_channel_mux_vc_t {
        vc_id: 1,
        role: ALDIS_LINK_CONTENT_PACKETS,
        ..aldis_channel_mux_vc_t::default()
    };
    let field = bb([0x5A_u8; 16]);
    let offer = aldis_channel_mux_input_t {
        kind: ALDIS_CHANNEL_MUX_INPUT_OFFER,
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
    let opportunity = aldis_channel_mux_input_t {
        kind: ALDIS_CHANNEL_MUX_INPUT_OPPORTUNITY,
        data: null(),
        data_len: 0,
        ..offer
    };
    let mut actions = aldis_channel_mux_actions_t::default();
    let mut status = aldis_channel_mux_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(aldis_channel_mux_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        let a = &raw mut actions;
        t.check(
            aldis_channel_mux_step(h, &raw const offer, out.as_mut_ptr(), 128, a, det_ptr)
                == ALDIS_OK
                && actions.count == 0,
        );
        t.check(
            aldis_channel_mux_step(h, &raw const opportunity, out.as_mut_ptr(), 128, a, det_ptr)
                == ALDIS_OK
                && actions.count == 1,
        );
        t.check(
            aldis_channel_mux_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.offers == 1
                && status.frames_out == 1,
        );
        aldis_channel_mux_deinit(h);
        t.check(aldis_channel_mux_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE);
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
    let tc = aldis_link_channel_t {
        protocol: ALDIS_LINK_PROTOCOL_TC,
        vc_id: 1,
        aos_edition: 0,
        uslp_upid: 0,
        uslp_map: 0,
        uslp_qos: ALDIS_LINK_QOS_SEQUENCE_CONTROLLED,
    };

    // MapSegmenter, TC: a VC with a Segment Header and the MAP 1; an SDU of 3 octets is one FDU.
    let mut sg = aldis_map_segmenter_t {
        words: [0; ALDIS_MAP_SEGMENTER_WORDS],
    };
    let h = &raw mut sg;
    let mut cfg = aldis_map_segmenter_config_t {
        channel: tc,
        max_fdu_len: bb(16),
        tc_segment_header: 1,
        map_count: 1,
        ..aldis_map_segmenter_config_t::default()
    };
    cfg.maps[0] = aldis_map_segmenter_map_t {
        map_id: 1,
        service: ALDIS_MAP_SERVICE_ANY,
        ..aldis_map_segmenter_map_t::default()
    };
    let sdu = bb([1_u8, 2, 3]);
    let submit = aldis_map_segmenter_input_t {
        kind: ALDIS_MAP_SEGMENTER_INPUT_SUBMIT_SDU,
        data: sdu.as_ptr(),
        data_len: sdu.len(),
        map_id: 1,
        handle: 0,
        qos: ALDIS_LINK_QOS_SEQUENCE_CONTROLLED,
        config: cfg,
    };
    let next = aldis_map_segmenter_input_t {
        kind: ALDIS_MAP_SEGMENTER_INPUT_NEXT_FDU,
        data: null(),
        data_len: 0,
        handle: 7,
        ..submit
    };
    let mut actions = aldis_map_segmenter_actions_t::default();
    let mut status = aldis_map_segmenter_status_t::default();
    let (mut armed, mut deadline) = (1_u8, 1_u64);
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(aldis_map_segmenter_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        t.check(
            aldis_map_segmenter_step(
                h,
                &raw const submit,
                0,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 0,
        );
        t.check(
            aldis_map_segmenter_step(
                h,
                &raw const next,
                0,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 1
                && actions.items[0].handle == 7
                && out[..4] == [0xC1, 1, 2, 3],
        );
        t.check(
            aldis_map_segmenter_next_deadline(h, &raw mut armed, &raw mut deadline, det_ptr)
                == ALDIS_OK
                && armed == 0,
        );
        t.check(
            aldis_map_segmenter_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.submitted == 1
                && status.fdus_out == 1,
        );
        aldis_map_segmenter_deinit(h);
        t.check(
            aldis_map_segmenter_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE,
        );
    }

    // MapReassembler, TC: the same FDU gives the SDU back.
    let mut ra = aldis_map_reassembler_t {
        words: [0; ALDIS_MAP_REASSEMBLER_WORDS],
    };
    let h = &raw mut ra;
    let mut cfg = aldis_map_reassembler_config_t {
        channel: tc,
        tc_segment_header: 1,
        map_count: 1,
        ..aldis_map_reassembler_config_t::default()
    };
    cfg.maps[0] = aldis_map_reassembler_map_t {
        vc_id: 1,
        map_id: 1,
        service: ALDIS_MAP_SERVICE_SDU,
        max_sdu_len: bb(16),
    };
    let fdu = bb([0xC1_u8, 1, 2, 3]);
    let input = aldis_map_reassembler_input_t {
        kind: ALDIS_MAP_REASSEMBLER_INPUT_FDU,
        data: fdu.as_ptr(),
        data_len: fdu.len(),
        vc_id: 1,
        map_id: 0,
        gap: 0,
        config: cfg,
    };
    let mut actions = aldis_map_reassembler_actions_t::default();
    let mut status = aldis_map_reassembler_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(aldis_map_reassembler_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        t.check(
            aldis_map_reassembler_step(
                h,
                &raw const input,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 1
                && out[..3] == [1, 2, 3],
        );
        t.check(
            aldis_map_reassembler_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.delivered == 1,
        );
        aldis_map_reassembler_deinit(h);
        t.check(
            aldis_map_reassembler_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE,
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
    let mut cp = aldis_cltu_packer_t {
        words: [0; ALDIS_CLTU_PACKER_WORDS],
    };
    let h = &raw mut cp;
    let cfg = aldis_cltu_packer_config_t {
        channel: aldis_link_channel_t {
            protocol: ALDIS_LINK_PROTOCOL_TC,
            vc_id: 0,
            aos_edition: 0,
            uslp_upid: 0,
            uslp_map: 0,
            uslp_qos: ALDIS_LINK_QOS_SEQUENCE_CONTROLLED,
        },
        max_frames: bb(2),
        max_unit_len: bb(32),
    };
    let frame = bb([0x20_u8, 0x01, 0x00, 0x08, 0xAA, 0xBB, 0xCC, 0xDD]);
    let add = aldis_cltu_packer_input_t {
        kind: ALDIS_CLTU_PACKER_INPUT_ADD_FRAME,
        data: frame.as_ptr(),
        data_len: frame.len(),
        qos: ALDIS_LINK_QOS_SEQUENCE_CONTROLLED,
        repetitions: 1,
        truncated: 0,
        config: cfg,
    };
    let flush = aldis_cltu_packer_input_t {
        kind: ALDIS_CLTU_PACKER_INPUT_FLUSH,
        data: null(),
        data_len: 0,
        ..add
    };
    let mut actions = aldis_cltu_packer_actions_t::default();
    let mut status = aldis_cltu_packer_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(aldis_cltu_packer_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        t.check(
            aldis_cltu_packer_step(
                h,
                &raw const add,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 0,
        );
        t.check(
            aldis_cltu_packer_step(
                h,
                &raw const flush,
                out.as_mut_ptr(),
                128,
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 1
                && actions.items[0].frames == 1
                && out[..8] == frame[..],
        );
        t.check(
            aldis_cltu_packer_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.frames_in == 1
                && status.units_out == 1,
        );
        aldis_cltu_packer_deinit(h);
        t.check(aldis_cltu_packer_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE);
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
    let cfg = aldis_sync_search_config_t {
        protocol: bb(ALDIS_LINK_PROTOCOL_TM),
        frame_len: bb(3),
        asm_errors: bb(1),
    };
    let frame = bb([0x12_u8, 0x34, 0x56]);
    let mut cadu = [0_u8; 7];
    let mut cadu_len = 0_usize;
    // SAFETY: every pointer is to a live local of the type, valid for the length given.
    unsafe {
        t.check(
            aldis_sync_attach(
                &raw const cfg,
                frame.as_ptr(),
                frame.len(),
                cadu.as_mut_ptr(),
                cadu.len(),
                &raw mut cadu_len,
                det_ptr,
            ) == ALDIS_OK
                && cadu_len == 7
                && cadu[..4] == [0x1A, 0xCF, 0xFC, 0x1D]
                && cadu[4..] == frame,
        );
        t.check(
            aldis_sync_attach(
                &raw const cfg,
                frame.as_ptr(),
                frame.len(),
                cadu.as_mut_ptr(),
                6,
                &raw mut cadu_len,
                det_ptr,
            ) == ALDIS_ERR_BUFFER_TOO_SMALL,
        );
    }
    // The randomizer: both sequences are involutions; a value that is neither fails.
    let mut data = bb([1_u8, 2, 3, 4]);
    // SAFETY: `data` is a live array of 4 octets.
    unsafe {
        for sequence in [ALDIS_SYNC_RANDOMIZER_131071, ALDIS_SYNC_RANDOMIZER_255] {
            t.check(
                aldis_sync_randomize(bb(sequence), data.as_mut_ptr(), data.len(), det_ptr)
                    == ALDIS_OK
                    && data != [1, 2, 3, 4],
            );
            t.check(
                aldis_sync_randomize(sequence, data.as_mut_ptr(), data.len(), det_ptr) == ALDIS_OK
                    && data == [1, 2, 3, 4],
            );
        }
        t.check(
            aldis_sync_randomize(bb(7), data.as_mut_ptr(), data.len(), det_ptr)
                == ALDIS_ERR_INVALID_CONFIG,
        );
    }
    // The search: the CADU in two chunks, one flipped bit in the ASM (tolerance 1).
    let mut storage = aldis_sync_search_t {
        words: [0; ALDIS_SYNC_SEARCH_WORDS],
    };
    let h = &raw mut storage;
    let mut stream = bb(cadu);
    stream[0] ^= 0x01;
    let chunk = |data: &[u8]| aldis_sync_search_input_t {
        kind: ALDIS_SYNC_SEARCH_INPUT_CHUNK,
        data: data.as_ptr(),
        data_len: data.len(),
        config: cfg,
    };
    let (first, second) = stream.split_at(3);
    let (first, second) = (chunk(first), chunk(second));
    let mut area = [0_u8; 64];
    let mut actions = aldis_sync_search_actions_t {
        count: 0,
        items: [aldis_sync_search_action_t::default(); ALDIS_SYNC_SEARCH_MAX_ACTIONS],
    };
    let mut status = aldis_sync_search_status_t::default();
    // SAFETY: every pointer is to a live local; the storage is a zeroed object of its type.
    unsafe {
        t.check(aldis_sync_search_init(h, &raw const cfg, det_ptr) == ALDIS_OK);
        t.check(
            aldis_sync_search_step(
                h,
                &raw const first,
                area.as_mut_ptr(),
                area.len(),
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 0,
        );
        t.check(
            aldis_sync_search_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.state == ALDIS_SYNC_SEARCH_STATE_SEARCHING,
        );
        t.check(
            aldis_sync_search_step(
                h,
                &raw const second,
                area.as_mut_ptr(),
                area.len(),
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 1
                && actions.items[0].errors == 1
                && actions.items[0].skipped_bits == 0
                && actions.items[0].unit.offset == 0
                && actions.items[0].unit.len == 3
                && area[..3] == frame,
        );
        t.check(
            aldis_sync_search_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.units_returned == 1
                && status.state == ALDIS_SYNC_SEARCH_STATE_SEARCHING,
        );
        // A chunk that ends inside a unit leaves the engine collecting; a reset ends that.
        let head = chunk(&cadu[..5]);
        t.check(
            aldis_sync_search_step(
                h,
                &raw const head,
                area.as_mut_ptr(),
                area.len(),
                &raw mut actions,
                det_ptr,
            ) == ALDIS_OK
                && actions.count == 0,
        );
        t.check(
            aldis_sync_search_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.state == ALDIS_SYNC_SEARCH_STATE_COLLECTING
                && status.partial_octets == 1,
        );
        let reset = aldis_sync_search_input_t {
            kind: ALDIS_SYNC_SEARCH_INPUT_RESET,
            ..head
        };
        let reconfigure = aldis_sync_search_input_t {
            kind: ALDIS_SYNC_SEARCH_INPUT_RECONFIGURE,
            data: null(),
            data_len: 0,
            ..head
        };
        for input in [reset, reconfigure] {
            t.check(
                aldis_sync_search_step(
                    h,
                    &raw const input,
                    area.as_mut_ptr(),
                    area.len(),
                    &raw mut actions,
                    det_ptr,
                ) == ALDIS_OK
                    && actions.count == 0,
            );
        }
        t.check(
            aldis_sync_search_status(h, &raw mut status, det_ptr) == ALDIS_OK
                && status.state == ALDIS_SYNC_SEARCH_STATE_SEARCHING
                && status.units_returned == 1,
        );
        aldis_sync_search_deinit(h);
        t.check(aldis_sync_search_status(h, &raw mut status, det_ptr) == ALDIS_ERR_INVALID_HANDLE);
    }
}

/// Calls every exported function of `aldis-ffi`.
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
