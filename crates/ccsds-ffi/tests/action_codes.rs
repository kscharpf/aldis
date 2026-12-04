//! The numeric codes of the actions that every engine returns (API-080). A caller switches on
//! `kind`; the code of a kind never changes, and one code space serves every protocol of an
//! engine, since one handle type serves them all (CABI-032). The values here are the ones
//! released in `include/ccsds/ccsds.h`; a change of one fails this test.

use ccsds_ffi::farm1::ccsds_farm1_action::*;
use ccsds_ffi::fop1::ccsds_fop1_action::*;
use ccsds_ffi::link::access::ccsds_access_generator_action::*;
use ccsds_ffi::link::bitstream::ccsds_bitstream_generator_action::*;
use ccsds_ffi::link::cltu::ccsds_cltu_packer_action::*;
use ccsds_ffi::link::extractor::ccsds_packet_extractor_action::*;
use ccsds_ffi::link::generator::ccsds_packet_generator_action::*;
use ccsds_ffi::link::mux::ccsds_channel_mux_action::*;
use ccsds_ffi::link::reassembler::ccsds_map_reassembler_action::*;
use ccsds_ffi::link::receiver::ccsds_frame_receiver_action::*;
use ccsds_ffi::link::segmenter::ccsds_map_segmenter_action::*;

#[test]
#[expect(
    clippy::as_conversions,
    reason = "the point of the test is the numeric value of each `repr(u32)` variant"
)]
fn the_action_codes_are_stable() {
    // req: API-080
    assert_eq!(
        [
            CCSDS_PACKET_GENERATOR_ACTION_DATA_FIELD as u32,
            CCSDS_PACKET_GENERATOR_ACTION_DISCARDED as u32,
            CCSDS_ACCESS_GENERATOR_ACTION_DATA_FIELD as u32,
            CCSDS_ACCESS_GENERATOR_ACTION_DISCARDED as u32,
            CCSDS_BITSTREAM_GENERATOR_ACTION_DATA_FIELD as u32,
            CCSDS_BITSTREAM_GENERATOR_ACTION_DISCARDED as u32,
            CCSDS_CHANNEL_MUX_ACTION_TRANSMIT as u32,
            CCSDS_CHANNEL_MUX_ACTION_INSERT_SDU_REPEATED as u32,
            CCSDS_CHANNEL_MUX_ACTION_DISCARDED as u32,
            CCSDS_MAP_SEGMENTER_ACTION_FDU as u32,
            CCSDS_MAP_SEGMENTER_ACTION_DISCARDED as u32,
            CCSDS_CLTU_PACKER_ACTION_DATA_UNIT as u32,
            CCSDS_CLTU_PACKER_ACTION_DISCARDED as u32,
        ],
        [0, 1, 0, 1, 0, 1, 0, 1, 2, 0, 1, 0, 1]
    );
    assert_eq!(
        [
            CCSDS_FRAME_RECEIVER_ACTION_FRAME_GAP as u32,
            CCSDS_FRAME_RECEIVER_ACTION_COUNT_DISCONTINUITY as u32,
            CCSDS_FRAME_RECEIVER_ACTION_FRAME_DISCARDED as u32,
            CCSDS_FRAME_RECEIVER_ACTION_LOSS_FLAG as u32,
            CCSDS_FRAME_RECEIVER_ACTION_DATA_FIELD as u32,
            CCSDS_FRAME_RECEIVER_ACTION_OCF as u32,
            CCSDS_FRAME_RECEIVER_ACTION_FSH_SDU as u32,
            CCSDS_FRAME_RECEIVER_ACTION_INSERT_SDU as u32,
            CCSDS_FRAME_RECEIVER_ACTION_TC_FRAME as u32,
            CCSDS_FRAME_RECEIVER_ACTION_PROTOCOL_CONTROL as u32,
        ],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
    );
    assert_eq!(
        [
            CCSDS_PACKET_EXTRACTOR_ACTION_PACKETS as u32,
            CCSDS_PACKET_EXTRACTOR_ACTION_INCOMPLETE_PACKET as u32,
            CCSDS_PACKET_EXTRACTOR_ACTION_DISCARDED as u32,
            CCSDS_PACKET_EXTRACTOR_ACTION_ERROR as u32,
            CCSDS_MAP_REASSEMBLER_ACTION_EVENT as u32,
            CCSDS_MAP_REASSEMBLER_ACTION_SDU as u32,
            CCSDS_MAP_REASSEMBLER_ACTION_PACKETS as u32,
            CCSDS_MAP_REASSEMBLER_ACTION_STREAM_DATA as u32,
            CCSDS_MAP_REASSEMBLER_ACTION_DISCARDED as u32,
        ],
        [0, 1, 2, 3, 0, 1, 2, 3, 4]
    );
    assert_eq!(
        [
            CCSDS_FARM1_ACTION_DELIVER as u32,
            CCSDS_FARM1_ACTION_FRAME_DISCARDED as u32,
            CCSDS_FARM1_ACTION_STATE_CHANGED as u32,
            CCSDS_FARM1_ACTION_UNLOCKED as u32,
            CCSDS_FOP1_ACTION_TRANSMIT as u32,
            CCSDS_FOP1_ACTION_ABORT as u32,
            CCSDS_FOP1_ACTION_TRANSFER_NOTIFY as u32,
            CCSDS_FOP1_ACTION_DIRECTIVE_NOTIFY as u32,
            CCSDS_FOP1_ACTION_ALERT as u32,
            CCSDS_FOP1_ACTION_SUSPEND as u32,
        ],
        [0, 1, 2, 3, 0, 1, 2, 3, 4, 5]
    );
}
