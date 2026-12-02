//! Helpers shared by the vector runners and the property tests of the packet engines: the
//! protocols' parameters from a scenario's `config`. Included by `#[path]` into each test.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only harness: malformed vectors must fail loudly (RS-018)"
)]
#![allow(dead_code, reason = "each test uses a part of the helpers")]

use aldis_aos::AosEdition;
use aldis_core::ids::{MapId, VcId};
use aldis_link::common::Qos;
use aldis_link::protocol::{AosParams, PacketChannel, PacketProtocolConfig, UslpParams};
use aldis_uslp::Upid;
use serde_json::{Map, Value};

/// AOS parameters from a scenario's `config`.
pub(crate) fn aos_params(config: &Map<String, Value>) -> AosParams {
    AosParams {
        edition: match config.get("aos_issue").map(num) {
            Some(4) => AosEdition::Issue4Compatible,
            _ => AosEdition::Issue5,
        },
    }
}

/// USLP parameters from a scenario's `config`.
pub(crate) fn uslp_params(config: &Map<String, Value>) -> UslpParams {
    UslpParams::new(
        Upid::from_bits(u8::try_from(config.get("upid").map_or(0, num)).unwrap()).unwrap(),
        MapId::<4>::new(u8::try_from(config.get("map_id").map_or(0, num)).unwrap()).unwrap(),
        match config.get("qos").and_then(Value::as_str) {
            None | Some("sequence_controlled") => Qos::SequenceControlled,
            Some("expedited") => Qos::Expedited,
            Some(other) => panic!("unknown qos {other}"),
        },
    )
    .unwrap()
}

/// The `PacketChannel` of a generator scenario's `config`.
pub(crate) fn packet_channel(config: &Map<String, Value>) -> PacketChannel {
    let vc = u8::try_from(num(&config["vc"])).unwrap();
    match config["protocol"].as_str().unwrap() {
        "tm" => PacketChannel::Tm {
            vc: VcId::<3>::new(vc).unwrap(),
        },
        "aos" => PacketChannel::Aos {
            vc: VcId::<6>::new(vc).unwrap(),
            params: aos_params(config),
        },
        "uslp" => PacketChannel::Uslp {
            vc: VcId::<6>::new(vc).unwrap(),
            params: uslp_params(config),
        },
        other => panic!("no engine for {other}"),
    }
}

/// The `PacketProtocolConfig` of an extractor scenario's `config`.
pub(crate) fn packet_protocol_config(config: &Map<String, Value>) -> PacketProtocolConfig {
    match config["protocol"].as_str().unwrap() {
        "tm" => PacketProtocolConfig::Tm,
        "aos" => PacketProtocolConfig::Aos(aos_params(config)),
        "uslp" => PacketProtocolConfig::Uslp(uslp_params(config)),
        other => panic!("no engine for {other}"),
    }
}

/// A JSON number.
pub(crate) fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v} is not a number"))
}

/// The packet version numbers of `config`.
pub(crate) fn pvns(config: &Map<String, Value>) -> Vec<u8> {
    config["valid_pvns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| u8::try_from(num(v)).unwrap())
        .collect()
}
