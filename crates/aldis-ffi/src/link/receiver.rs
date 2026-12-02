//! C ABI of the `FrameReceiver` (LNK-060…LNK-064, LNK-079…LNK-081, LNK-003, CABI-030…032,
//! CABI-040; M4 plan D4, WP-7b).
//!
//! One opaque handle (`aldis_frame_receiver_t`) in the pattern of [`crate::link`]: the caller
//! declares the typed storage, `_init` places the engine of the protocol named in the
//! configuration in it, and every input is one `_step` call that returns the actions of the
//! input in a fixed-capacity actions struct. The octets of a delivered part go to the caller's
//! `out` area and the action holds their `aldis_range_t` (API-061). The status is a read-only
//! call (API-056); there is no callback. A failed call leaves the engine as it was and writes no
//! actions (API-058).
//!
//! **Protocol.** The first member of the configuration names the protocol (`protocol`, an
//! `ALDIS_LINK_PROTOCOL_*` constant): TM, TC, AOS, or USLP.
//!
//! **Frames.** A frame reaches the `FrameReceiver` as octets: the handle decodes it with the
//! codec of the protocol and the channel of its configuration (the FECF, and the FHEC of AOS,
//! are checked there, RS-023), takes it through `NoSecurity`, and gives the `Plain` frame to the
//! engine. A caller whose channel applies SDLS to the frame, or whose frame the codec refuses,
//! reports the loss with `CALLER_DISCARD` (LNK-080). The codec's error for a frame it refuses is
//! the error of the call, and the engine does not see the frame.
//!
//! The receiver holds `ALDIS_LINK_MAX_VIRTUAL_CHANNELS` VC entries (CABI-030).

#[cfg(feature = "aos")]
use aldis::aos::{AosEdition, AosFrame, AosPhysicalChannelConfig, AosVirtualChannelConfig};
#[cfg(feature = "aos")]
use aldis::core::ids::SpacecraftId;
use aldis::core::ids::{MapId, VcId};
use aldis::core::security::NoSecurity;
use aldis::core::{Error, ErrorKind, Result, SecuritySlices, field};
#[cfg(feature = "aos")]
use aldis::link::protocol::Aos;
use aldis::link::protocol::Protocol;
#[cfg(feature = "tc")]
use aldis::link::protocol::Tc;
#[cfg(feature = "tm")]
use aldis::link::protocol::Tm;
#[cfg(feature = "uslp")]
use aldis::link::protocol::Uslp;
#[cfg(feature = "aos")]
use aldis::link::receiver::AosChannel;
#[cfg(feature = "aos")]
use aldis::link::receiver::AosContent;
#[cfg(feature = "aos")]
use aldis::link::receiver::AosVc;
#[cfg(feature = "uslp")]
use aldis::link::receiver::MapSet;
#[cfg(feature = "tc")]
use aldis::link::receiver::TcChannel;
#[cfg(feature = "tc")]
use aldis::link::receiver::TcVc;
#[cfg(feature = "tm")]
use aldis::link::receiver::TmChannel;
#[cfg(feature = "tm")]
use aldis::link::receiver::TmVc;
#[cfg(feature = "uslp")]
use aldis::link::receiver::UslpChannel;
#[cfg(feature = "uslp")]
use aldis::link::receiver::UslpVc;
use aldis::link::receiver::{
    CallerDiscardReason, ChannelScope, DeliveryService, DiscardReason, FRAME_RECEIVER_MAX_ACTIONS,
    FrameReceiver, FrameReceiverConfig, ReceiveProtocol, ReceiverInput, ReceiverOutput,
    ReceiverStatus, VcEntry,
};
#[cfg(feature = "tc")]
use aldis::tc::{
    MapConfig as TcMapConfig, PhysicalChannelConfig as TcPhysical, TcFrame, TcMapId,
    TcSpacecraftId, TcVcId, VcConfig as TcVcConfig,
};
#[cfg(feature = "tm")]
use aldis::tm::{
    DataFieldContent, FirstHeaderPointer, FshLen, TmFrame, TmPhysicalChannelConfig,
    TmVirtualChannelConfig,
};
#[cfg(feature = "uslp")]
use aldis::uslp::{
    MapConfig as UslpMapConfig, PhysicalChannelConfig as UslpPhysical, TransferFrameType,
    UslpFrame, UslpMapId, UslpSpacecraftId, UslpVcId, VcConfig as UslpVcConfig,
};

use super::common::{
    ALDIS_LINK_DISCARD_CRC_MISMATCH, ALDIS_LINK_DISCARD_HEADER_UNCORRECTABLE,
    ALDIS_LINK_DISCARD_NOT_SERVED, ALDIS_LINK_DISCARD_SECURITY, ALDIS_LINK_DISCARD_UNKNOWN_CHANNEL,
    ALDIS_LINK_SCOPE_MASTER_CHANNEL, ALDIS_LINK_SCOPE_VIRTUAL_CHANNEL, aldis_link_content,
    aldis_link_discard, aldis_link_service, range,
};
use crate::abi::{self, Out, flag};
use crate::capacities::ALDIS_LINK_MAX_VIRTUAL_CHANNELS;
use crate::handle::{self, Storage};
#[cfg(feature = "aos")]
use crate::link::aldis_link_channel_t;
#[cfg(feature = "aos")]
use crate::link::aos_params;
use crate::link::{aldis_link_protocol, unsupported_protocol};
use crate::mirror::{mirror, parse};
use crate::range::aldis_range_t;

/// The VC entries of the receiver: `ALDIS_LINK_MAX_VIRTUAL_CHANNELS` (CABI-030).
const V: usize = ALDIS_LINK_MAX_VIRTUAL_CHANNELS;

/// The most actions one `aldis_frame_receiver_step` returns (LNK-074).
pub const ALDIS_FRAME_RECEIVER_MAX_ACTIONS: usize = 5;
const _: () = assert!(ALDIS_FRAME_RECEIVER_MAX_ACTIONS == FRAME_RECEIVER_MAX_ACTIONS);

/// 64-bit words of one `aldis_frame_receiver_t` (CABI-031): the tag and the largest of the
/// engines of TM, TC, AOS, and USLP at the build capacities.
pub const ALDIS_FRAME_RECEIVER_WORDS: usize = 82;
const _: () =
    assert!(size_of::<crate::handle::Slot<FrameReceiverState>>() <= ALDIS_FRAME_RECEIVER_WORDS * 8);

type Fr<P> = FrameReceiver<P, V>;

/// The `FrameReceiver` of the protocol chosen at `aldis_frame_receiver_init` (LNK-001).
///
/// The receiver holds no octet buffer, so its state is small and is placed by value.
pub(crate) enum FrameReceiverState {
    /// TM.
    #[cfg(feature = "tm")]
    Tm(Fr<Tm>),
    /// TC.
    #[cfg(feature = "tc")]
    Tc(Fr<Tc>),
    /// AOS.
    #[cfg(feature = "aos")]
    Aos(Fr<Aos>),
    /// USLP.
    #[cfg(feature = "uslp")]
    Uslp(Fr<Uslp>),
}

/// The kind of an `aldis_frame_receiver_input_t` (LNK-050, LNK-053, LNK-079, LNK-080, LNK-003;
/// API-057).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of
/// the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum aldis_frame_receiver_input {
    /// A frame (`data`): the handle decodes it with the codec of the protocol (LNK-050).
    ALDIS_FRAME_RECEIVER_INPUT_FRAME = 0,
    /// The octets of a frame the caller rejected, for the Insert Zone only (`data`; LNK-079).
    ALDIS_FRAME_RECEIVER_INPUT_RAW_FRAME = 1,
    /// A frame the caller discarded before the engine (`reason`; LNK-080).
    ALDIS_FRAME_RECEIVER_INPUT_CALLER_DISCARD = 2,
    /// The coding sublayer reports that frames were lost (LNK-053).
    ALDIS_FRAME_RECEIVER_INPUT_FRAME_LOSS = 3,
    /// Replace the configuration (`config`; LNK-003): the expected counts restart. The protocol
    /// cannot change.
    ALDIS_FRAME_RECEIVER_INPUT_RECONFIGURE = 4,
}
mirror!(pub aldis_frame_receiver_input: u32 {
    ALDIS_FRAME_RECEIVER_INPUT_FRAME,
    ALDIS_FRAME_RECEIVER_INPUT_RAW_FRAME,
    ALDIS_FRAME_RECEIVER_INPUT_CALLER_DISCARD,
    ALDIS_FRAME_RECEIVER_INPUT_FRAME_LOSS,
    ALDIS_FRAME_RECEIVER_INPUT_RECONFIGURE
});

/// The kind of an `aldis_frame_receiver_action_t` (API-057; docs/04-engines.md §4–§5).
///
/// A `uint32_t` field is one of the enumerators below; the type itself is not a field type of
/// the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum aldis_frame_receiver_action {
    /// Frames are missing before this one (`scope`, `vc_id`, `missing`; LNK-051).
    ALDIS_FRAME_RECEIVER_ACTION_FRAME_GAP = 0,
    /// A count that repeats or goes backwards (`scope`, `vc_id`; LNK-051).
    ALDIS_FRAME_RECEIVER_ACTION_COUNT_DISCONTINUITY = 1,
    /// The frame was rejected (`reason`, `vc_present`, `vc_id`, `map_present`, `map_id`;
    /// LNK-050, LNK-080). It is the last action of the frame.
    ALDIS_FRAME_RECEIVER_ACTION_FRAME_DISCARDED = 2,
    /// The coding sublayer lost frames: the Frame Loss signal applies to every VC (LNK-053).
    ALDIS_FRAME_RECEIVER_ACTION_LOSS_FLAG = 3,
    /// The data field of a frame for a VC (`vc_id`, `data`, `bit_count_present`, `bit_count`,
    /// `pointer_present`, `pointer`, `gap`, `replay_present`, `replay`; LNK-050, LNK-077).
    ALDIS_FRAME_RECEIVER_ACTION_DATA_FIELD = 4,
    /// The OCF of a frame (`scope`, `vc_id`, `ocf`, `replay_present`, `replay`; LNK-053).
    ALDIS_FRAME_RECEIVER_ACTION_OCF = 5,
    /// The Secondary Header of a TM frame, with its ID octet (`scope`, `vc_id`, `data`;
    /// LNK-053).
    ALDIS_FRAME_RECEIVER_ACTION_FSH_SDU = 6,
    /// The Insert Zone of an AOS or USLP frame (`data`, `replay_present`, `replay`; LNK-053).
    ALDIS_FRAME_RECEIVER_ACTION_INSERT_SDU = 7,
    /// A TC frame, whole, for FARM-1 (`vc_id`, `data`; LNK-081).
    ALDIS_FRAME_RECEIVER_ACTION_TC_FRAME = 8,
    /// A USLP frame with the Protocol Control Command Flag set, whole, for the COP (`vc_id`,
    /// `data`; LNK-081).
    ALDIS_FRAME_RECEIVER_ACTION_PROTOCOL_CONTROL = 9,
}
mirror!(pub aldis_frame_receiver_action: u32 {
    ALDIS_FRAME_RECEIVER_ACTION_FRAME_GAP,
    ALDIS_FRAME_RECEIVER_ACTION_COUNT_DISCONTINUITY,
    ALDIS_FRAME_RECEIVER_ACTION_FRAME_DISCARDED,
    ALDIS_FRAME_RECEIVER_ACTION_LOSS_FLAG,
    ALDIS_FRAME_RECEIVER_ACTION_DATA_FIELD,
    ALDIS_FRAME_RECEIVER_ACTION_OCF,
    ALDIS_FRAME_RECEIVER_ACTION_FSH_SDU,
    ALDIS_FRAME_RECEIVER_ACTION_INSERT_SDU,
    ALDIS_FRAME_RECEIVER_ACTION_TC_FRAME,
    ALDIS_FRAME_RECEIVER_ACTION_PROTOCOL_CONTROL
});

/// A `FrameReceiver` in caller storage: the caller declares an object of this type, and the
/// pointer to it is the handle (LNK-050, CABI-031, CABI-032). The words are the library's.
#[repr(C)]
pub struct aldis_frame_receiver_t {
    /// The slot of [`handle`]: the tag, then the state.
    pub words: [u64; ALDIS_FRAME_RECEIVER_WORDS],
}

impl Storage for aldis_frame_receiver_t {
    type State = FrameReceiverState;
    const MAGIC: u32 = 0x414C_4652; // "ALFR"
}

/// One virtual channel of a `FrameReceiver` (132.0 §5 Table 5-2; 232.0 §5; 732.0 §5 Table 5-2;
/// 732.1 §5 Table 5-2; LNK-050).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_frame_receiver_vc_t {
    /// The VCID: 0 to 7 for TM, 0 to 63 for TC, AOS, and USLP. A VC is listed once.
    pub vc_id: u8,
    /// `ALDIS_LINK_CONTENT_*`. TM: `PACKETS`, `VCA`, `UNSERVED`; AOS: all four; TC and USLP:
    /// `UNSERVED`, else served.
    pub content: u32,
    /// TM and AOS: 1 when the frames of the VC carry an OCF, else 0.
    pub ocf: u8,
    /// TM: the octets of the Secondary Header with its ID octet (2 to 64), 0 for none.
    pub fsh_len: u8,
    /// USLP: 1 when the COP is in effect on the VC (732.1 §4.3.7.2), else 0.
    pub cop: u8,
    /// USLP: the MAP IDs of the VC as a bit mask, bit `n` for MAP `n`.
    pub maps: u16,
}

/// The configuration of a `FrameReceiver` (LNK-050, LNK-079; docs/04-engines.md §3.1).
///
/// Zero-initialize the struct before setting members: a member that the chosen `protocol` does not
/// read is ignored (OI-92).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_frame_receiver_config_t {
    /// `ALDIS_LINK_PROTOCOL_*`: TM, TC, AOS, or USLP.
    pub protocol: u32,
    /// The octets of a frame of the physical channel; the most, where frames vary in length (TC,
    /// variable-length USLP).
    pub frame_len: usize,
    /// 1 when frames carry a FECF, else 0.
    pub fecf: u8,
    /// 1 to accept raw frames (LNK-079), else 0; only with an Insert Zone.
    pub raw_frames: u8,
    /// TM, USLP: `ALDIS_LINK_SERVICE_*` of the OCF (132.0 §3.5–3.9, 732.1 §3.11.2.4).
    pub ocf_service: u32,
    /// TM: `ALDIS_LINK_SERVICE_*` of the Secondary Header.
    pub fsh_service: u32,
    /// AOS, USLP: the octets of the Insert Zone, 0 for none.
    pub insert_zone_len: usize,
    /// AOS: 1 when frames have an FHEC, else 0.
    pub aos_fhec: u8,
    /// AOS: `ALDIS_AOS_EDITION_*` (AOS-001); 0 is Issue 5.
    pub aos_edition: u8,
    /// USLP: 1 for a variable-length channel (no Insert Zone), else 0.
    pub uslp_variable: u8,
    /// The number of entries of `vcs`, at most `ALDIS_LINK_MAX_VIRTUAL_CHANNELS`.
    pub vc_count: usize,
    /// The virtual channels; those from `vc_count` on are not read.
    pub vcs: [aldis_frame_receiver_vc_t; ALDIS_LINK_MAX_VIRTUAL_CHANNELS],
}

/// One input of a `FrameReceiver` (API-057, CABI-040). A field that the kind does not use is
/// ignored.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct aldis_frame_receiver_input_t {
    /// `ALDIS_FRAME_RECEIVER_INPUT_*`.
    pub kind: u32,
    /// For `FRAME` and `RAW_FRAME`: the frame, read once and copied (API-060). `data` is checked
    /// on every kind and must not overlap the storage or `out`: `NULL` only with `data_len` 0.
    pub data: *const u8,
    /// The octets at `data`.
    pub data_len: usize,
    /// For `CALLER_DISCARD`: `ALDIS_LINK_DISCARD_CRC_MISMATCH`, `_HEADER_UNCORRECTABLE`, or
    /// `_SECURITY`.
    pub reason: u32,
    /// For `RECONFIGURE`: the new configuration.
    pub config: aldis_frame_receiver_config_t,
}

/// One action of a `FrameReceiver` (API-057, API-061). A field that the kind does not use is 0.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_frame_receiver_action_t {
    /// `ALDIS_FRAME_RECEIVER_ACTION_*`.
    pub kind: u32,
    /// For the actions about a channel: `ALDIS_LINK_SCOPE_*`.
    pub scope: u32,
    /// For `FRAME_DISCARDED`: `ALDIS_LINK_DISCARD_*`.
    pub reason: u32,
    /// For `FRAME_DISCARDED`: 1 when `vc_id` is the VC the engine read from the frame.
    pub vc_present: u8,
    /// The VCID of the scope, of the frame, or of the delivered part.
    pub vc_id: u8,
    /// For `FRAME_DISCARDED`: 1 when `map_id` is the MAP of the frame (USLP).
    pub map_present: u8,
    /// For `FRAME_DISCARDED`: the MAP ID.
    pub map_id: u8,
    /// 1 when `replay` is the Replay Flag of an AOS frame (LNK-054).
    pub replay_present: u8,
    /// The Replay Flag, 0 or 1.
    pub replay: u8,
    /// For `DATA_FIELD`: 1 when `pointer` is the First Header Pointer of a TM frame header.
    pub pointer_present: u8,
    /// For `DATA_FIELD`: the First Header Pointer.
    pub pointer: u16,
    /// For `DATA_FIELD`: 1 when a gap or discontinuity was detected for the VC since the last
    /// data field delivered for it (LNK-051, LNK-061).
    pub gap: u8,
    /// For `DATA_FIELD` of a `B_PDU`: 1 when `bit_count` is the number of valid bits.
    pub bit_count_present: u8,
    /// For `DATA_FIELD` of a `B_PDU`: the valid bits of `data` (LNK-077).
    pub bit_count: usize,
    /// For `OCF`: the 32 bits of the OCF as a big-endian word; `aldis_ocf_*` classifies it.
    pub ocf: u32,
    /// For `FRAME_GAP`: the number of frames missing.
    pub missing: u64,
    /// The delivered octets in `out`: the data field, the FSH, the Insert Zone, or the frame.
    pub data: aldis_range_t,
}

/// The actions of one input of a `FrameReceiver`.
///
/// Requirements: LNK-050, LNK-060, LNK-074, CABI-040; docs/04-engines.md §4.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_frame_receiver_actions_t {
    /// The number of actions in `items`, at most `ALDIS_FRAME_RECEIVER_MAX_ACTIONS`.
    pub count: usize,
    /// The actions; those from `count` on are zero.
    pub items: [aldis_frame_receiver_action_t; ALDIS_FRAME_RECEIVER_MAX_ACTIONS],
}

/// A read-only snapshot of a `FrameReceiver` (API-056, LNK-002).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct aldis_frame_receiver_status_t {
    /// Frames taken and processed, discarded ones included.
    pub frames_in: u64,
    /// Raw frames taken (LNK-079).
    pub raw_frames_in: u64,
    /// Inputs the receiver refused with an error (API-058).
    pub refused: u64,
    /// `FRAME_LOSS` inputs (LNK-053).
    pub frame_loss: u64,
    /// Frames discarded as unknown channel (LNK-050).
    pub unknown_channel: u64,
    /// Frames discarded as not served (LNK-050).
    pub not_served: u64,
    /// Frames the caller discarded for a wrong FECF (LNK-080).
    pub crc_mismatch: u64,
    /// Frames the caller discarded for an AOS FHEC it could not correct (LNK-080).
    pub header_uncorrectable: u64,
    /// Frames the caller discarded for a failed SDLS verification (LNK-080).
    pub security: u64,
    /// OID frames (LNK-052).
    pub oid_frames: u64,
    /// `FRAME_GAP` actions (LNK-051).
    pub gaps: u64,
    /// `COUNT_DISCONTINUITY` actions (LNK-051).
    pub count_discontinuities: u64,
}

/// The AOS edition of the configuration `c` (AOS-001).
///
/// # Errors
/// `InvalidField` for an `aos_edition` that is no `ALDIS_AOS_EDITION_*` constant.
#[cfg(feature = "aos")]
fn aos_edition(c: &aldis_frame_receiver_config_t) -> Result<AosEdition> {
    let channel = aldis_link_channel_t {
        aos_edition: c.aos_edition,
        ..aldis_link_channel_t::default()
    };
    Ok(aos_params(&channel)?.edition)
}

fn service(value: u32) -> Result<DeliveryService> {
    Ok(match parse::<aldis_link_service>(value)? {
        aldis_link_service::ALDIS_LINK_SERVICE_NONE => DeliveryService::None,
        aldis_link_service::ALDIS_LINK_SERVICE_VC => DeliveryService::Vc,
        aldis_link_service::ALDIS_LINK_SERVICE_MC => DeliveryService::Mc,
    })
}

/// The error of a frame length the codec's physical channel refuses, named as the C member
/// `frame_len` (the codec says `max_frame_len` where the length is a maximum).
fn frame_len_member(e: Error) -> Error {
    if e.field() == Some(field::MAX_FRAME_LEN) {
        Error::new(ErrorKind::InvalidConfig).with_field(field::FRAME_LEN)
    } else {
        e
    }
}

const fn bad_content() -> Error {
    Error::new(ErrorKind::InvalidConfig).with_field(field::DATA_FIELD_CONTENT)
}

/// A protocol of the `FrameReceiver` in the C ABI: its configuration from the flat struct and its
/// `Plain` frame from octets (RS-023).
trait RxProtocol: ReceiveProtocol
where
    <Self as Protocol>::Vc: Into<u8>,
{
    /// The channel parameters of `c`.
    fn channel(c: &aldis_frame_receiver_config_t) -> Result<Self::Channel>;

    /// The parameters of the VC `vc` of `c`.
    fn vc_params(vc: &aldis_frame_receiver_vc_t, id: Self::Vc) -> Result<Self::VcParams>;

    /// The raw First Header Pointer of the frame header in the C action; 0 where the protocol
    /// has none (the action then says `pointer_present` 0).
    fn raw_header_pointer(pointer: Self::HeaderPointer) -> u16;

    /// The `Plain` frame of `octets` for `config`: the codec decodes it, and it takes the `Plain`
    /// step through `NoSecurity`. The codec knows no VC, as the receiver counts frames of
    /// channels that are not configured too (OI-77).
    fn plain<'a>(
        config: &FrameReceiverConfig<Self, V>,
        octets: &'a [u8],
    ) -> Result<Self::Plain<'a>>;
}

/// The receiver configuration of `c` for the protocol `P`.
fn rx_config<P: RxProtocol>(c: &aldis_frame_receiver_config_t) -> Result<FrameReceiverConfig<P, V>>
where
    <P as Protocol>::Vc: Into<u8>,
{
    let mut parsed: [Option<VcEntry<P>>; V] = [None; V];
    for (slot, vc) in parsed.iter_mut().zip(&c.vcs).take(c.vc_count) {
        let id = P::Vc::try_from(vc.vc_id)?;
        *slot = Some(VcEntry::new(id, P::vc_params(vc, id)?));
    }
    let channel = P::channel(c)?;
    let config = match parsed.first().copied().flatten() {
        // Without an entry there is nothing to list.
        None => FrameReceiverConfig::<P, V>::new(channel, &[])?,
        // The first entry fills the array; only the first `vc_count` of it are given on.
        Some(filler) => {
            let mut entries = [filler; V];
            for (dst, src) in entries.iter_mut().zip(parsed.iter().flatten()) {
                *dst = *src;
            }
            let listed = entries
                .get(..c.vc_count)
                .ok_or(Error::new(ErrorKind::CapacityExceeded).with_field(field::VC_ID))?;
            FrameReceiverConfig::<P, V>::new(channel, listed)?
        }
    };
    config.with_raw_frames(flag(c.raw_frames)?)
}

#[cfg(feature = "tm")]
impl RxProtocol for Tm {
    fn raw_header_pointer(pointer: FirstHeaderPointer) -> u16 {
        pointer.get()
    }

    fn channel(c: &aldis_frame_receiver_config_t) -> Result<TmChannel> {
        let ocf = service(c.ocf_service)?;
        let fsh = service(c.fsh_service)?;
        let physical = TmPhysicalChannelConfig::new(c.frame_len, flag(c.fecf)?)?;
        Ok(TmChannel::new(physical, ocf, fsh))
    }

    fn vc_params(vc: &aldis_frame_receiver_vc_t, id: VcId<3>) -> Result<TmVc> {
        let (content, served) = match parse::<aldis_link_content>(vc.content)? {
            aldis_link_content::ALDIS_LINK_CONTENT_PACKETS => (DataFieldContent::Packets, true),
            aldis_link_content::ALDIS_LINK_CONTENT_VCA => (DataFieldContent::VcaSdu, true),
            // The receiver does not serve the VC; what it carries is then of no concern.
            aldis_link_content::ALDIS_LINK_CONTENT_UNSERVED => (DataFieldContent::Packets, false),
            aldis_link_content::ALDIS_LINK_CONTENT_BITSTREAM => return Err(bad_content()),
        };
        let mut config = TmVirtualChannelConfig::new(id, content);
        if flag(vc.ocf)? {
            config = config.with_ocf();
        }
        if vc.fsh_len > 0 {
            let len = FshLen::new(vc.fsh_len)
                .ok_or(Error::new(ErrorKind::InvalidConfig).with_field(field::FSH_LEN))?;
            config = config.with_fsh(len);
        }
        Ok(TmVc::new(config, served))
    }

    fn plain<'a>(
        config: &FrameReceiverConfig<Self, V>,
        octets: &'a [u8],
    ) -> Result<Self::Plain<'a>> {
        TmFrame::decode(octets, config.channel().physical())?.into_plain(NoSecurity)
    }
}

/// A lookup that holds no AOS virtual channel. Correct because the receiver lays the frame out
/// itself from its own configuration (`plain_octets`); the codec only checks FECF, FHEC, and length.
#[cfg(feature = "aos")]
struct NoAosVcs;

#[cfg(feature = "aos")]
impl aldis::core::lookup::ChannelLookup<SpacecraftId<10>, VcId<6>> for NoAosVcs {
    type Vc = AosVirtualChannelConfig;

    fn has_spacecraft(&self, _: SpacecraftId<10>) -> bool {
        false
    }

    fn vc(&self, _: SpacecraftId<10>, _: VcId<6>) -> Option<AosVirtualChannelConfig> {
        None
    }
}

#[cfg(feature = "aos")]
impl RxProtocol for Aos {
    fn raw_header_pointer((): ()) -> u16 {
        0
    }

    fn channel(c: &aldis_frame_receiver_config_t) -> Result<AosChannel> {
        let fhec = flag(c.aos_fhec)?;
        let fecf = flag(c.fecf)?;
        let physical = |edition| {
            AosPhysicalChannelConfig::new(c.frame_len, fhec, c.insert_zone_len, fecf, edition)
        };
        // The edition is read after the length checks, as before it was a managed parameter of
        // the physical channel. On an invalid edition, `Issue5` is only a placeholder: it lets the
        // length checks of `physical` run first, and the edition error is returned after them.
        match aos_edition(c) {
            Ok(edition) => Ok(AosChannel::new(physical(edition)?)),
            Err(e) => physical(AosEdition::Issue5).and(Err(e)),
        }
    }

    fn vc_params(vc: &aldis_frame_receiver_vc_t, _: VcId<6>) -> Result<AosVc> {
        let content = match parse::<aldis_link_content>(vc.content)? {
            aldis_link_content::ALDIS_LINK_CONTENT_PACKETS => AosContent::Packets,
            aldis_link_content::ALDIS_LINK_CONTENT_VCA => AosContent::Vca,
            aldis_link_content::ALDIS_LINK_CONTENT_BITSTREAM => AosContent::Bitstream,
            aldis_link_content::ALDIS_LINK_CONTENT_UNSERVED => AosContent::Unserved,
        };
        Ok(AosVc::new(content, flag(vc.ocf)?))
    }

    fn plain<'a>(
        config: &FrameReceiverConfig<Self, V>,
        octets: &'a [u8],
    ) -> Result<Self::Plain<'a>> {
        AosFrame::decode(octets, config.channel().physical(), &NoAosVcs)?.into_plain(NoSecurity)
    }
}

/// A lookup that holds no TC channel: as for AOS, the receiver reads the octets itself.
#[cfg(feature = "tc")]
struct NoTcChannels(TcPhysical);

#[cfg(feature = "tc")]
impl aldis::core::lookup::PhysicalLookup for NoTcChannels {
    type Physical = TcPhysical;

    fn physical_channel(&self) -> TcPhysical {
        self.0
    }
}

#[cfg(feature = "tc")]
impl aldis::core::lookup::ChannelLookup<TcSpacecraftId, TcVcId> for NoTcChannels {
    type Vc = TcVcConfig;

    fn has_spacecraft(&self, _: TcSpacecraftId) -> bool {
        false
    }

    fn vc(&self, _: TcSpacecraftId, _: TcVcId) -> Option<TcVcConfig> {
        None
    }
}

#[cfg(feature = "tc")]
impl aldis::core::lookup::MapLookup<TcSpacecraftId, TcVcId, TcMapId> for NoTcChannels {
    type Map = TcMapConfig;

    fn map(&self, _: TcSpacecraftId, _: TcVcId, _: TcMapId) -> Option<TcMapConfig> {
        None
    }
}

#[cfg(feature = "tc")]
impl RxProtocol for Tc {
    fn raw_header_pointer((): ()) -> u16 {
        0
    }

    fn channel(c: &aldis_frame_receiver_config_t) -> Result<TcChannel> {
        // The C member is `frame_len` for every protocol: the TC codec names the same length
        // `max_frame_len`.
        let physical = TcPhysical::new(c.frame_len, flag(c.fecf)?).map_err(frame_len_member)?;
        Ok(TcChannel::new(physical))
    }

    fn vc_params(vc: &aldis_frame_receiver_vc_t, _: VcId<6>) -> Result<TcVc> {
        Ok(match parse::<aldis_link_content>(vc.content)? {
            aldis_link_content::ALDIS_LINK_CONTENT_UNSERVED => TcVc::UNSERVED,
            aldis_link_content::ALDIS_LINK_CONTENT_PACKETS
            | aldis_link_content::ALDIS_LINK_CONTENT_VCA
            | aldis_link_content::ALDIS_LINK_CONTENT_BITSTREAM => TcVc::SERVED,
        })
    }

    fn plain<'a>(
        config: &FrameReceiverConfig<Self, V>,
        octets: &'a [u8],
    ) -> Result<Self::Plain<'a>> {
        // TC frames vary in length: the codec takes the length of the frame it is given.
        let channels = NoTcChannels(TcPhysical::new(octets.len(), config.fecf())?);
        TcFrame::decode(octets, &channels)?.into_plain(NoSecurity)
    }
}

/// A lookup that holds no USLP channel: as for AOS, the receiver reads the octets itself.
#[cfg(feature = "uslp")]
struct NoUslpChannels(UslpPhysical);

#[cfg(feature = "uslp")]
impl aldis::core::lookup::PhysicalLookup for NoUslpChannels {
    type Physical = UslpPhysical;

    fn physical_channel(&self) -> UslpPhysical {
        self.0
    }
}

#[cfg(feature = "uslp")]
impl aldis::core::lookup::ChannelLookup<UslpSpacecraftId, UslpVcId> for NoUslpChannels {
    type Vc = UslpVcConfig;

    fn has_spacecraft(&self, _: UslpSpacecraftId) -> bool {
        false
    }

    fn vc(&self, _: UslpSpacecraftId, _: UslpVcId) -> Option<UslpVcConfig> {
        None
    }
}

#[cfg(feature = "uslp")]
impl aldis::core::lookup::MapLookup<UslpSpacecraftId, UslpVcId, UslpMapId> for NoUslpChannels {
    type Map = UslpMapConfig;

    fn map(&self, _: UslpSpacecraftId, _: UslpVcId, _: UslpMapId) -> Option<UslpMapConfig> {
        None
    }
}

/// The set of MAP IDs of a bit mask.
#[cfg(feature = "uslp")]
fn map_set(mask: u16) -> Result<MapSet> {
    let set_bits = || (0..16u8).filter(move |bit| (mask >> bit) & 1 != 0);
    let Some(first) = set_bits().next() else {
        return Ok(MapSet::default());
    };
    // The first MAP fills the array, so the set holds only the MAPs of the mask.
    let mut ids = [MapId::<4>::try_from(first)?; 16];
    for (slot, bit) in ids.iter_mut().zip(set_bits()) {
        *slot = MapId::<4>::try_from(bit)?;
    }
    Ok(MapSet::new(&ids))
}

#[cfg(feature = "uslp")]
impl RxProtocol for Uslp {
    fn raw_header_pointer((): ()) -> u16 {
        0
    }

    fn channel(c: &aldis_frame_receiver_config_t) -> Result<UslpChannel> {
        let ocf = service(c.ocf_service)?;
        let physical = if flag(c.uslp_variable)? {
            // A variable-length channel has no Insert Zone: the member is not read.
            UslpPhysical::new(TransferFrameType::Variable, c.frame_len, 0, flag(c.fecf)?)
                .map_err(frame_len_member)?
        } else {
            UslpPhysical::new(
                TransferFrameType::Fixed,
                c.frame_len,
                c.insert_zone_len,
                flag(c.fecf)?,
            )?
        };
        UslpChannel::new(physical, ocf)
    }

    fn vc_params(vc: &aldis_frame_receiver_vc_t, _: VcId<6>) -> Result<UslpVc> {
        use aldis::link::receiver::{CopInEffect, VcService};
        let service = if parse::<aldis_link_content>(vc.content)?
            == aldis_link_content::ALDIS_LINK_CONTENT_UNSERVED
        {
            VcService::Unserved
        } else {
            VcService::Served
        };
        let cop = if flag(vc.cop)? {
            CopInEffect::Enabled
        } else {
            CopInEffect::Disabled
        };
        Ok(UslpVc::new(map_set(vc.maps)?, cop, service))
    }

    fn plain<'a>(
        config: &FrameReceiverConfig<Self, V>,
        octets: &'a [u8],
    ) -> Result<Self::Plain<'a>> {
        // The codec takes the length of the frame it is given; the receiver refuses a frame of
        // another length than the channel's (LNK-050).
        let physical = config.channel().physical();
        let pc = UslpPhysical::new(
            physical.frame_type(),
            octets.len(),
            physical.insert_zone_len(),
            physical.fecf(),
        )?;
        UslpFrame::decode(octets, &NoUslpChannels(pc))?.into_plain(NoSecurity)
    }
}

/// A scope of an action, as the C struct writes it: the scope and the VCID.
fn scope_of<W: Into<u8>>(scope: ChannelScope<W>) -> (u32, u8) {
    match scope {
        ChannelScope::MasterChannel => (ALDIS_LINK_SCOPE_MASTER_CHANNEL, 0),
        ChannelScope::VirtualChannel(vc) => (ALDIS_LINK_SCOPE_VIRTUAL_CHANNEL, vc.into()),
    }
}

/// The Replay Flag of an action as presence and value.
fn replay_of(replay: Option<bool>) -> (u8, u8) {
    (u8::from(replay.is_some()), u8::from(replay == Some(true)))
}

const fn discard_reason(reason: DiscardReason) -> u32 {
    match reason {
        DiscardReason::UnknownChannel => ALDIS_LINK_DISCARD_UNKNOWN_CHANNEL,
        DiscardReason::NotServed => ALDIS_LINK_DISCARD_NOT_SERVED,
        DiscardReason::CrcMismatch => ALDIS_LINK_DISCARD_CRC_MISMATCH,
        DiscardReason::HeaderUncorrectable => ALDIS_LINK_DISCARD_HEADER_UNCORRECTABLE,
        DiscardReason::Security => ALDIS_LINK_DISCARD_SECURITY,
    }
}

fn caller_reason(value: u32) -> Result<CallerDiscardReason> {
    match parse::<aldis_link_discard>(value)? {
        aldis_link_discard::ALDIS_LINK_DISCARD_CRC_MISMATCH => Ok(CallerDiscardReason::CrcMismatch),
        aldis_link_discard::ALDIS_LINK_DISCARD_HEADER_UNCORRECTABLE => {
            Ok(CallerDiscardReason::HeaderUncorrectable)
        }
        aldis_link_discard::ALDIS_LINK_DISCARD_SECURITY => Ok(CallerDiscardReason::Security),
        // The engine decides these two; a caller does not report them.
        aldis_link_discard::ALDIS_LINK_DISCARD_UNKNOWN_CHANNEL
        | aldis_link_discard::ALDIS_LINK_DISCARD_NOT_SERVED => Err(abi::invalid_argument()),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm for each of the ten actions of the receiver"
)]
fn rx_action<P: RxProtocol>(output: &ReceiverOutput<P>) -> aldis_frame_receiver_action_t
where
    <P as Protocol>::Vc: Into<u8>,
{
    let none = aldis_frame_receiver_action_t::default();
    match output {
        ReceiverOutput::FrameGap { scope, missing } => {
            let (scope, vc_id) = scope_of(*scope);
            aldis_frame_receiver_action_t {
                kind: ALDIS_FRAME_RECEIVER_ACTION_FRAME_GAP,
                scope,
                vc_id,
                missing: *missing,
                ..none
            }
        }
        ReceiverOutput::CountDiscontinuity { scope } => {
            let (scope, vc_id) = scope_of(*scope);
            aldis_frame_receiver_action_t {
                kind: ALDIS_FRAME_RECEIVER_ACTION_COUNT_DISCONTINUITY,
                scope,
                vc_id,
                ..none
            }
        }
        ReceiverOutput::FrameDiscarded { reason, vc, map } => aldis_frame_receiver_action_t {
            kind: ALDIS_FRAME_RECEIVER_ACTION_FRAME_DISCARDED,
            reason: discard_reason(*reason),
            vc_present: u8::from(vc.is_some()),
            vc_id: vc.map_or(0, Into::into),
            map_present: u8::from(map.is_some()),
            map_id: map.map_or(0, MapId::get),
            ..none
        },
        ReceiverOutput::LossFlag => aldis_frame_receiver_action_t {
            kind: ALDIS_FRAME_RECEIVER_ACTION_LOSS_FLAG,
            ..none
        },
        ReceiverOutput::DataField {
            vc,
            data,
            bit_count,
            pointer,
            gap,
            replay,
        } => {
            let (replay_present, replay) = replay_of(*replay);
            aldis_frame_receiver_action_t {
                kind: ALDIS_FRAME_RECEIVER_ACTION_DATA_FIELD,
                vc_id: (*vc).into(),
                data: range(*data),
                bit_count_present: u8::from(bit_count.is_some()),
                bit_count: bit_count.unwrap_or(0),
                pointer_present: u8::from(pointer.is_some()),
                pointer: pointer.map_or(0, P::raw_header_pointer),
                gap: u8::from(*gap),
                replay_present,
                replay,
                ..none
            }
        }
        ReceiverOutput::Ocf { scope, ocf, replay } => {
            let (scope, vc_id) = scope_of(*scope);
            let (replay_present, replay) = replay_of(*replay);
            aldis_frame_receiver_action_t {
                kind: ALDIS_FRAME_RECEIVER_ACTION_OCF,
                scope,
                vc_id,
                ocf: u32::from_be_bytes(ocf.to_octets()),
                replay_present,
                replay,
                ..none
            }
        }
        ReceiverOutput::FshSdu { scope, sdu } => {
            let (scope, vc_id) = scope_of(*scope);
            aldis_frame_receiver_action_t {
                kind: ALDIS_FRAME_RECEIVER_ACTION_FSH_SDU,
                scope,
                vc_id,
                data: range(*sdu),
                ..none
            }
        }
        ReceiverOutput::InsertSdu { sdu, replay } => {
            let (replay_present, replay) = replay_of(*replay);
            aldis_frame_receiver_action_t {
                kind: ALDIS_FRAME_RECEIVER_ACTION_INSERT_SDU,
                data: range(*sdu),
                replay_present,
                replay,
                ..none
            }
        }
        ReceiverOutput::TcFrame { vc, frame } => aldis_frame_receiver_action_t {
            kind: ALDIS_FRAME_RECEIVER_ACTION_TC_FRAME,
            vc_id: (*vc).into(),
            data: range(*frame),
            ..none
        },
        ReceiverOutput::ProtocolControl { vc, frame } => aldis_frame_receiver_action_t {
            kind: ALDIS_FRAME_RECEIVER_ACTION_PROTOCOL_CONTROL,
            vc_id: (*vc).into(),
            data: range(*frame),
            ..none
        },
    }
}

/// One step of `engine`, in the protocol `P` (API-057): the actions in their C form.
fn rx_run<P: RxProtocol>(
    engine: &mut Fr<P>,
    input: &aldis_frame_receiver_input_t,
    data: &[u8],
    area: &mut crate::abi::UninitBuf<'_>,
) -> Result<aldis_frame_receiver_actions_t>
where
    <P as Protocol>::Vc: Into<u8>,
{
    let list = match parse::<aldis_frame_receiver_input>(input.kind)? {
        aldis_frame_receiver_input::ALDIS_FRAME_RECEIVER_INPUT_FRAME => {
            // A frame the codec refuses is the error of the call (RS-023).
            let plain = P::plain(engine.config(), data)?;
            engine.step(ReceiverInput::Frame(plain), area)?
        }
        aldis_frame_receiver_input::ALDIS_FRAME_RECEIVER_INPUT_RAW_FRAME => {
            engine.step(ReceiverInput::RawFrame(data), area)?
        }
        aldis_frame_receiver_input::ALDIS_FRAME_RECEIVER_INPUT_CALLER_DISCARD => engine.step(
            ReceiverInput::CallerDiscard(caller_reason(input.reason)?),
            area,
        )?,
        aldis_frame_receiver_input::ALDIS_FRAME_RECEIVER_INPUT_FRAME_LOSS => {
            engine.step(ReceiverInput::FrameLoss, area)?
        }
        aldis_frame_receiver_input::ALDIS_FRAME_RECEIVER_INPUT_RECONFIGURE => engine.step(
            ReceiverInput::Reconfigure(rx_config::<P>(&input.config)?),
            area,
        )?,
    };
    let mut result = aldis_frame_receiver_actions_t::default();
    for (slot, output) in result.items.iter_mut().zip(list.iter()) {
        *slot = rx_action(output);
    }
    // `list` holds at most `FRAME_RECEIVER_MAX_ACTIONS` actions, the length of `items`.
    result.count = list.len();
    Ok(result)
}

fn rx_state(c: &aldis_frame_receiver_config_t) -> Result<FrameReceiverState> {
    match parse::<aldis_link_protocol>(c.protocol)? {
        #[cfg(feature = "tm")]
        aldis_link_protocol::ALDIS_LINK_PROTOCOL_TM => {
            Ok(FrameReceiverState::Tm(Fr::new(rx_config::<Tm>(c)?)))
        }
        #[cfg(not(feature = "tm"))]
        aldis_link_protocol::ALDIS_LINK_PROTOCOL_TM => Err(unsupported_protocol()),
        #[cfg(feature = "tc")]
        aldis_link_protocol::ALDIS_LINK_PROTOCOL_TC => {
            Ok(FrameReceiverState::Tc(Fr::new(rx_config::<Tc>(c)?)))
        }
        #[cfg(not(feature = "tc"))]
        aldis_link_protocol::ALDIS_LINK_PROTOCOL_TC => Err(unsupported_protocol()),
        #[cfg(feature = "aos")]
        aldis_link_protocol::ALDIS_LINK_PROTOCOL_AOS => {
            Ok(FrameReceiverState::Aos(Fr::new(rx_config::<Aos>(c)?)))
        }
        #[cfg(not(feature = "aos"))]
        aldis_link_protocol::ALDIS_LINK_PROTOCOL_AOS => Err(unsupported_protocol()),
        #[cfg(feature = "uslp")]
        aldis_link_protocol::ALDIS_LINK_PROTOCOL_USLP => {
            Ok(FrameReceiverState::Uslp(Fr::new(rx_config::<Uslp>(c)?)))
        }
        #[cfg(not(feature = "uslp"))]
        aldis_link_protocol::ALDIS_LINK_PROTOCOL_USLP => Err(unsupported_protocol()),
    }
}

impl FrameReceiverState {
    /// One step: the input is parsed once into the engine's type (CABI-040).
    fn step(
        &mut self,
        input: &aldis_frame_receiver_input_t,
        data: &[u8],
        area: &mut crate::abi::UninitBuf<'_>,
    ) -> Result<aldis_frame_receiver_actions_t> {
        let reconfigure = parse::<aldis_frame_receiver_input>(input.kind)?
            == aldis_frame_receiver_input::ALDIS_FRAME_RECEIVER_INPUT_RECONFIGURE;
        // A reconfiguration keeps the protocol of the engine (LNK-003).
        let same = |want: aldis_link_protocol| {
            parse::<aldis_link_protocol>(input.config.protocol).map(|p| p == want)
        };
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(e) => {
                if reconfigure && !same(aldis_link_protocol::ALDIS_LINK_PROTOCOL_TM)? {
                    return Err(unsupported_protocol());
                }
                rx_run(e, input, data, area)
            }
            #[cfg(feature = "tc")]
            Self::Tc(e) => {
                if reconfigure && !same(aldis_link_protocol::ALDIS_LINK_PROTOCOL_TC)? {
                    return Err(unsupported_protocol());
                }
                rx_run(e, input, data, area)
            }
            #[cfg(feature = "aos")]
            Self::Aos(e) => {
                if reconfigure && !same(aldis_link_protocol::ALDIS_LINK_PROTOCOL_AOS)? {
                    return Err(unsupported_protocol());
                }
                // The edition of the new configuration is read before its other members.
                if reconfigure {
                    aos_edition(&input.config)?;
                }
                rx_run(e, input, data, area)
            }
            #[cfg(feature = "uslp")]
            Self::Uslp(e) => {
                if reconfigure && !same(aldis_link_protocol::ALDIS_LINK_PROTOCOL_USLP)? {
                    return Err(unsupported_protocol());
                }
                rx_run(e, input, data, area)
            }
        }
    }

    const fn status(&self) -> ReceiverStatus {
        match self {
            #[cfg(feature = "tm")]
            Self::Tm(e) => *e.status(),
            #[cfg(feature = "tc")]
            Self::Tc(e) => *e.status(),
            #[cfg(feature = "aos")]
            Self::Aos(e) => *e.status(),
            #[cfg(feature = "uslp")]
            Self::Uslp(e) => *e.status(),
        }
    }
}

/// Places a `FrameReceiver` that has seen no frame in `storage` (LNK-050, LNK-051; CABI-031,
/// CABI-032).
///
/// # Errors
/// `ALDIS_ERR_INVALID_FIELD` for `NULL` or misaligned `storage` or `cfg`, a flag that is not 0
/// or 1, or a constant that is none; `ALDIS_ERR_INVALID_CONFIG` (`frame_len`) for a frame length
/// that leaves no data field octet, (`vc_id`) for a VC listed twice, (`fsh_len`) outside 2 to 64,
/// (`data_field_content`) for `BITSTREAM` on TM, (`raw_frames`) without an Insert Zone;
/// `ALDIS_ERR_OUT_OF_RANGE` (`vc_id`, `map_id`); `ALDIS_ERR_CAPACITY_EXCEEDED` (`vc_id`) for
/// more than `ALDIS_LINK_MAX_VIRTUAL_CHANNELS` VCs.
///
/// # Safety
/// `storage` is valid for writes of one `aldis_frame_receiver_t` and outlives its use; `cfg` is
/// valid for a read; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_frame_receiver_init(
    storage: *mut aldis_frame_receiver_t,
    cfg: *const aldis_frame_receiver_config_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `cfg` is valid for a read as `# Safety` states; `abi::read` checks NULL and
        // alignment.
        let cfg = unsafe { abi::read(cfg) }?;
        let state = rx_state(&cfg)?;
        // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init` checks NULL
        // and alignment.
        unsafe { handle::init(storage, state) }
    })
}

/// The engine behind `h`.
///
/// # Safety
/// As for `handle::get`.
#[expect(unsafe_code, reason = "checks a caller handle (CABI-032, GEN-071)")]
unsafe fn rx_engine(h: *mut aldis_frame_receiver_t) -> Result<handle::Handle<FrameReceiverState>> {
    // SAFETY: forwarded from the caller.
    unsafe { handle::get(h) }
}

handle::step_io!(
    aldis_frame_receiver_t,
    aldis_frame_receiver_input_t,
    aldis_frame_receiver_actions_t
);

impl handle::Step for aldis_frame_receiver_t {
    fn step(
        state: &mut FrameReceiverState,
        input: &aldis_frame_receiver_input_t,
        data: &[u8],
        area: &mut crate::abi::UninitBuf<'_>,
        actions: Out<'_, aldis_frame_receiver_actions_t>,
    ) -> Result<()> {
        actions.set(state.step(input, data, area)?);
        Ok(())
    }
}

/// Runs one input of the `FrameReceiver` (API-057, CABI-040).
///
/// The octets of the delivered parts go to `out`, which must hold at least the frame length of
/// the configuration (LNK-075).
///
/// # Errors
/// `ALDIS_ERR_INVALID_HANDLE`; `ALDIS_ERR_INVALID_FIELD` for a CABI-022 violation or a constant
/// that is none; for `FRAME`: the error of the codec for a frame it refuses (`LengthMismatch`
/// (`frame_len`), `Malformed`, `ReservedValue`, a failed FECF), then `LengthMismatch`
/// (`frame_len`), `BufferTooSmall`, `Malformed`, `InvalidField`, `ReservedValue` of the engine
/// (API-058); for `RAW_FRAME`: `ALDIS_ERR_INVALID_CONFIG` (`raw_frames`) while the option is
/// off; for `RECONFIGURE`: as `aldis_frame_receiver_init`, and `ALDIS_ERR_INVALID_CONFIG`
/// (`link_protocol`) for another protocol. The engine is unchanged (an engine error counts as
/// `refused`) and `actions` is not written.
///
/// # Safety
/// `h` is a handle from `aldis_frame_receiver_init` whose storage is still valid, or detectably
/// invalid storage; `input` is valid for a read, and its `data` for `data_len` octets; `out` is
/// valid for `out_cap` octets of writes (it may be `NULL` when `out_cap` is 0); `actions` is
/// valid for one write; `err` is `NULL` or valid for one write. No other thread uses the
/// storage (CABI-050).
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_frame_receiver_step(
    h: *mut aldis_frame_receiver_t,
    input: *const aldis_frame_receiver_input_t,
    out: *mut u8,
    out_cap: usize,
    actions: *mut aldis_frame_receiver_actions_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: every pointer is valid as `# Safety` states; `handle` checks them.
    unsafe { handle::step::<aldis_frame_receiver_t>(h, input, out, out_cap, actions, err) }
}

/// Reads the counters of the `FrameReceiver` (API-056, LNK-002). It changes nothing.
///
/// # Errors
/// `ALDIS_ERR_INVALID_HANDLE`; `ALDIS_ERR_INVALID_FIELD` for a CABI-022 violation.
///
/// # Safety
/// As for [`aldis_frame_receiver_step`]; `status` is valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_frame_receiver_status(
    h: *mut aldis_frame_receiver_t,
    status: *mut aldis_frame_receiver_status_t,
    err: *mut crate::aldis_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `h` is a valid or detectably invalid handle as `# Safety` states.
        let h = unsafe { rx_engine(h) }?;
        // SAFETY: `status` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap with storage.
        let status = unsafe { abi::out_disjoint(status, &[h.range()]) }?;
        let s = h.read(FrameReceiverState::status);
        status.set(aldis_frame_receiver_status_t {
            frames_in: s.frames_in.get(),
            raw_frames_in: s.raw_frames_in.get(),
            refused: s.refused.get(),
            frame_loss: s.frame_loss.get(),
            unknown_channel: s.unknown_channel.get(),
            not_served: s.not_served.get(),
            crc_mismatch: s.crc_mismatch.get(),
            header_uncorrectable: s.header_uncorrectable.get(),
            security: s.security.get(),
            oid_frames: s.oid_frames.get(),
            gaps: s.gaps.get(),
            count_discontinuities: s.count_discontinuities.get(),
        });
        Ok(())
    })
}

/// Releases the storage: later calls on it fail with `ALDIS_ERR_INVALID_HANDLE` (CABI-032). An
/// invalid handle is ignored.
///
/// # Safety
/// As for [`aldis_frame_receiver_step`].
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aldis_frame_receiver_deinit(h: *mut aldis_frame_receiver_t) {
    // SAFETY: forwarded from the caller; `handle::deinit` checks the tag.
    unsafe { handle::deinit(h) }
}
