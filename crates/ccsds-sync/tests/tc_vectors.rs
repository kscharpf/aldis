//! Runs the TC synchronization and channel coding conformance vectors of `test-vectors/tc-sync/`
//! (BCH(63,56), TC 255-bit pseudo-randomizer, and BCH CLTU encode/decode) against the Rust API
//! (SYNC-021…SYNC-028, TV-012, TV-023). Every output is compared exactly.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only harness: malformed vectors must fail loudly (RS-018)"
)]

use ccsds_core::{Error, ErrorDetail};
use ccsds_sync::{
    BchDecodeMode, CltuConfig, CltuRandomize, StartSeqErrors, bch_decode, bch_encode, cltu_decode,
    cltu_encode, cltu_encoded_len, randomize_tc,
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

fn decode_mode(c: &Map<String, Value>) -> BchDecodeMode {
    match c["mode"].as_str().unwrap() {
        "error_detecting" => BchDecodeMode::ErrorDetecting,
        "error_correcting" => BchDecodeMode::ErrorCorrecting,
        other => panic!("unexpected mode {other}"),
    }
}

fn run_bch_encode(case: &CodecCase) -> Outcome {
    let raw = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    let info: [u8; 7] = raw.try_into().unwrap();
    let cw = bch_encode(info);
    ok(&json!({ "output_hex": hex::encode(&cw) }))
}

fn run_bch_decode(case: &CodecCase) -> Outcome {
    let c = case.config.as_ref().unwrap();
    let mode = decode_mode(c);
    let raw = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    let cw: [u8; 8] = raw.try_into().unwrap();
    match bch_decode(cw, mode) {
        Ok(d) => ok(&json!({
            "output_hex": hex::encode(d.info()),
            "corrected_errors": d.corrected_errors(),
        })),
        Err(e) => err(&e),
    }
}

fn run_randomize_tc(case: &CodecCase) -> Outcome {
    let mut buf = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    randomize_tc(&mut buf);
    ok(&json!({ "output_hex": hex::encode(&buf) }))
}

fn run_cltu_encode(case: &CodecCase) -> Outcome {
    let c = case.config.as_ref().unwrap();
    let rand = if c["randomize"].as_bool().unwrap() {
        CltuRandomize::Enabled
    } else {
        CltuRandomize::Disabled
    };
    let data = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    let out_len = c.get("out_len").map_or_else(
        || cltu_encoded_len(data.len()).unwrap_or(0),
        |v| usize::try_from(v.as_u64().unwrap()).unwrap(),
    );
    let mut out = vec![0xEE_u8; out_len];
    match cltu_encode(&data, rand, &mut out) {
        Ok(n) => {
            let Some(written) = out.get(..n) else {
                panic!("cltu_encode length {n} exceeds buffer {}", out.len());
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

fn run_cltu_decode(case: &CodecCase) -> Outcome {
    let c = case.config.as_ref().unwrap();
    let mode = decode_mode(c);
    let start_errors = match c["start_errors"].as_u64().unwrap() {
        0 => StartSeqErrors::Zero,
        1 => StartSeqErrors::One,
        other => panic!("unexpected start_errors {other}"),
    };
    let rand = if c["randomize"].as_bool().unwrap() {
        CltuRandomize::Enabled
    } else {
        CltuRandomize::Disabled
    };
    let cfg = match CltuConfig::new(mode, start_errors, rand) {
        Ok(cfg) => cfg,
        Err(e) => return err(&e),
    };
    let input = hex::decode(case.input_hex.as_deref().unwrap()).unwrap();
    let out_len = c.get("out_len").map_or_else(
        || input.len().saturating_add(16),
        |v| usize::try_from(v.as_u64().unwrap()).unwrap(),
    );
    let mut out = vec![0xEE_u8; out_len];
    match cltu_decode(&input, cfg, &mut out) {
        Ok(d) => {
            let Some(decoded) = out.get(..d.data_len()) else {
                panic!(
                    "cltu_decode length {} exceeds buffer {}",
                    d.data_len(),
                    out.len()
                );
            };
            ok(&json!({
                "output_hex": hex::encode(decoded),
                "codewords": d.codewords(),
                "start_errors": d.start_errors(),
                "corrected_errors": d.corrected_errors(),
                "consumed": d.consumed(),
                "terminated_by_rejection": d.terminated_by_rejection(),
            }))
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
        "bch_encode" => run_bch_encode(case),
        "bch_decode" => run_bch_decode(case),
        "randomize_tc" => run_randomize_tc(case),
        "cltu_encode" => run_cltu_encode(case),
        "cltu_decode" => run_cltu_decode(case),
        other => panic!("unexpected operation {other}"),
    }
}

fn check(name: &str) {
    let path = format!("tc-sync/{name}.json");
    let report = run_codec_file(&path, run);
    report.assert_passed();
}

#[test]
fn tc_bch() {
    // req: SYNC-021, SYNC-022, SYNC-023, TV-012, TV-023
    check("tc_bch");
}

#[test]
fn tc_randomizer() {
    // req: SYNC-025, TV-012, TV-023
    check("tc_randomizer");
}

#[test]
fn tc_cltu() {
    // req: SYNC-021, SYNC-022, SYNC-023, SYNC-024, SYNC-025, SYNC-026, SYNC-027, SYNC-028, TV-012, TV-023
    check("tc_cltu");
}
