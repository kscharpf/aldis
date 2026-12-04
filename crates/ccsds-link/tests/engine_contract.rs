//! Engines can move between threads and can be shared by reference (GEN-033, RS-013). `Send`
//! and `Sync` hold only for a type without a `Cell`, a `RefCell`, or a raw pointer, so the
//! assertions below fail to compile for any of them; they do not exclude a `Mutex` or an atomic
//! field, which are `Sync`. The crate forbids `unsafe` (GEN-070), so no manual `Send` or `Sync`
//! implementation can override the compiler. No check keeps a `Mutex` or an atomic out of the
//! library crates; `no_std` has no `Mutex`, and GEN-030 to GEN-032 forbid global state.

use ccsds_link::access::AccessGenerator;
use ccsds_link::bitstream::BitstreamGenerator;
use ccsds_link::cltu::CltuPacker;
use ccsds_link::extractor::PacketExtractor;
use ccsds_link::generator::PacketGenerator;
use ccsds_link::mux::ChannelMux;
use ccsds_link::reassembler::MapReassembler;
use ccsds_link::receiver::FrameReceiver;
use ccsds_link::segmenter::MapSegmenter;

/// `T` can move to another thread, can be shared by reference (so it holds no `Cell` or
/// `RefCell`), and owns its data.
const fn plain_engine<T: Send + Sync + Clone + 'static>() {}

#[test]
fn engines_move_between_threads_and_have_no_interior_mutability() {
    // req: GEN-033, RS-013
    plain_engine::<PacketGenerator<24, 64>>();
    plain_engine::<AccessGenerator<64>>();
    plain_engine::<BitstreamGenerator<64>>();
    plain_engine::<ChannelMux<4, 64>>();
    plain_engine::<MapSegmenter<4, 128>>();
    plain_engine::<CltuPacker<64>>();
    plain_engine::<FrameReceiver<8>>();
    plain_engine::<PacketExtractor<100, 24>>();
    plain_engine::<MapReassembler<4, 64>>();
}
