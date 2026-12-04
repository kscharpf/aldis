//! Runs the TM channel coding conformance vectors of `test-vectors/tm-coding/`
//! (Reed-Solomon (255,223)/(255,239) with interleaving and virtual fill, and basic rate-1/2 K=7
//! convolutional encoding and Viterbi decoding) against the Rust API (SYNC-029…SYNC-035, TV-012,
//! TV-023). Every output is compared exactly.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only harness: malformed vectors must fail loudly (RS-018)"
)]

use ccsds_core::{Error, ErrorDetail};
use ccsds_sync::{
    InterleaveDepth, RsCapability, RsConfig, conv_decode_terminated, conv_encode,
    conv_encode_terminated, rs_decode, rs_encode,
};
use ccsds_testkit::hex;
use ccsds_testkit::model::CodecCase;
use ccsds_testkit::runner::{Outcome, run_codec_file};
use serde_json::{Map, Value, json};

fn err(e: &Error) -> Outcome {
    Outcome::Err {
        kind: e.kind().name().to_owned(),
        field: e.field().map(ccsds_core::FieldId::code),
    }
}

fn ok(pairs: &Value) -> Outcome {
    Outcome::Ok(pairs.as_object().cloned().unwrap_or_default())
}

fn rs_config(c: &Map<String, Value>) -> Result<RsConfig, Error> {
    let cap = match c["e"].as_u64().unwrap() {
        16 => RsCapability::E16,
        8 => RsCapability::E8,
        _ => return Err(Error::new(ccsds_core::ErrorKind::InvalidConfig)),
    };
    let depth = InterleaveDepth::new(usize::try_from(c["interleave"].as_u64().unwrap()).unwrap())?;
    let vfill = usize::try_from(c["virtual_fill"].as_u64().unwrap()).unwrap();
    RsConfig::new(cap, depth, vfill)
}

fn run_rs_encode(case: &CodecCase) -> Outcome {
    let c = case.config.as_ref().unwrap();
    let cfg = match rs_config(c) {
        Ok(cfg) => cfg,
        Err(e) => return err(&e),
    };
    let info = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    let out_len = c.get("out_len").map_or_else(
        || cfg.codeblock_len(),
        |v| usize::try_from(v.as_u64().unwrap()).unwrap(),
    );
    let mut out = vec![0xEE_u8; out_len];
    match rs_encode(cfg, &info, &mut out) {
        Ok(n) => {
            let Some(written) = out.get(..n) else {
                panic!("rs_encode length {n} exceeds buffer {}", out.len());
            };
            ok(&json!({ "output_hex": hex::encode(written) }))
        }
        Err(e) => {
            assert!(
                out.iter().all(|&b| b == 0xEE),
                "nothing is written on error"
            );
            if let Some(needed) = case.expect.values.get("needed") {
                let needed = usize::try_from(needed.as_u64().unwrap()).unwrap();
                assert_eq!(e.detail(), ErrorDetail::Needed(needed));
            }
            err(&e)
        }
    }
}

fn run_rs_decode(case: &CodecCase) -> Outcome {
    let c = case.config.as_ref().unwrap();
    let cfg = match rs_config(c) {
        Ok(cfg) => cfg,
        Err(e) => return err(&e),
    };
    let cb = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    let out_len = c.get("out_len").map_or_else(
        || cfg.info_len(),
        |v| usize::try_from(v.as_u64().unwrap()).unwrap(),
    );
    let mut out = vec![0xEE_u8; out_len];
    match rs_decode(cfg, &cb, &mut out) {
        Ok(d) => {
            let Some(decoded) = out.get(..d.info_len()) else {
                panic!(
                    "rs_decode length {} exceeds buffer {}",
                    d.info_len(),
                    out.len()
                );
            };
            ok(&json!({
                "output_hex": hex::encode(decoded),
                "corrected_symbols": d.corrected_symbols(),
            }))
        }
        Err(e) => {
            if matches!(
                e.kind(),
                ccsds_core::ErrorKind::LengthMismatch | ccsds_core::ErrorKind::BufferTooSmall
            ) {
                assert!(
                    out.iter().all(|&b| b == 0xEE),
                    "nothing is written on length/buffer error"
                );
            }
            if let Some(needed) = case.expect.values.get("needed") {
                let needed = usize::try_from(needed.as_u64().unwrap()).unwrap();
                assert_eq!(e.detail(), ErrorDetail::Needed(needed));
            }
            err(&e)
        }
    }
}

fn run_conv_encode(case: &CodecCase, terminated: bool) -> Outcome {
    let data = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    let default_len = if terminated {
        data.len().saturating_add(1).saturating_mul(2)
    } else {
        data.len().saturating_mul(2)
    };
    let out_len = case
        .config
        .as_ref()
        .and_then(|c| c.get("out_len"))
        .map_or(default_len, |v| {
            usize::try_from(v.as_u64().unwrap()).unwrap()
        });
    let mut out = vec![0xEE_u8; out_len];
    let res = if terminated {
        conv_encode_terminated(&data, &mut out)
    } else {
        conv_encode(&data, &mut out)
    };
    match res {
        Ok(n) => {
            let Some(written) = out.get(..n) else {
                panic!("conv encode length {n} exceeds buffer {}", out.len());
            };
            ok(&json!({ "output_hex": hex::encode(written) }))
        }
        Err(e) => {
            assert!(
                out.iter().all(|&b| b == 0xEE),
                "nothing is written on error"
            );
            if let Some(needed) = case.expect.values.get("needed") {
                let needed = usize::try_from(needed.as_u64().unwrap()).unwrap();
                assert_eq!(e.detail(), ErrorDetail::Needed(needed));
            }
            err(&e)
        }
    }
}

fn run_conv_decode_terminated(case: &CodecCase) -> Outcome {
    let syms = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    let default_len = (syms.len() / 2).saturating_sub(1);
    let out_len = case
        .config
        .as_ref()
        .and_then(|c| c.get("out_len"))
        .map_or(default_len, |v| {
            usize::try_from(v.as_u64().unwrap()).unwrap()
        });
    let mut out = vec![0xEE_u8; out_len];
    match conv_decode_terminated(&syms, &mut out) {
        Ok(n) => {
            let Some(decoded) = out.get(..n) else {
                panic!(
                    "conv_decode_terminated length {n} exceeds buffer {}",
                    out.len()
                );
            };
            ok(&json!({ "output_hex": hex::encode(decoded) }))
        }
        Err(e) => {
            assert!(
                out.iter().all(|&b| b == 0xEE),
                "nothing is written on error"
            );
            if let Some(needed) = case.expect.values.get("needed") {
                let needed = usize::try_from(needed.as_u64().unwrap()).unwrap();
                assert_eq!(e.detail(), ErrorDetail::Needed(needed));
            }
            err(&e)
        }
    }
}

fn run(case: &CodecCase) -> Outcome {
    match case.operation.as_str() {
        "rs_encode" => run_rs_encode(case),
        "rs_decode" => run_rs_decode(case),
        "conv_encode" => run_conv_encode(case, false),
        "conv_encode_terminated" => run_conv_encode(case, true),
        "conv_decode_terminated" => run_conv_decode_terminated(case),
        other => panic!("unexpected operation {other}"),
    }
}

fn check(name: &str) {
    let path = format!("tm-coding/{name}.json");
    let report = run_codec_file(&path, run);
    report.assert_passed();
}

#[test]
fn rs_255_223() {
    // req: SYNC-029, SYNC-030, SYNC-031, SYNC-032, TV-012, TV-023
    check("rs_255_223");
}

#[test]
fn rs_255_239() {
    // req: SYNC-029, SYNC-030, SYNC-031, SYNC-032, TV-012, TV-023
    check("rs_255_239");
}

#[test]
fn conv_r12_k7() {
    // req: SYNC-033, SYNC-034, SYNC-035, TV-012, TV-023
    check("conv_r12_k7");
}
