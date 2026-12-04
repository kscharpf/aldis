//! Runs the FARM-1 conformance scenarios of `test-vectors/cop1/scenarios/` against
//! `Farm1::step` and `Farm1::clcw` (COP-002, COP-005, COP-006, COP-030…COP-037, TV-010…TV-012,
//! TV-023). Every step's outputs and state must match exactly; an unknown input fails.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only harness: malformed vectors must fail loudly (RS-018)"
)]

use ccsds_cop1::{
    Farm1, Farm1Config, Farm1Event, Farm1Input, Farm1Notify, Farm1Output, Farm1State, Farm1Window,
    FduKind,
};
use ccsds_core::ids::FrameSeqNum;
use ccsds_core::security::{NoSecurity, SecurityLayout};
use ccsds_core::time::Instant;
use ccsds_core::{DecodeMode, SecuritySlices};
use ccsds_tc::{
    Clcw, ClcwStatus, PhysicalChannelConfig, SegmentHeaderUse, TcSpacecraftId, TcVcId, VcConfig,
    VcTable, check_frame,
};
use ccsds_testkit::{ScenarioFile, VectorFile, hex};
use serde_json::{Map, Value, json};

const FILES: [&str; 3] = [
    "farm1_table.json",
    "farm1_window.json",
    "farm1_flow_clcw.json",
];

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v} is not a number"))
}

fn byte(v: &Value) -> u8 {
    u8::try_from(num(v)).unwrap()
}

const fn state_name(s: Farm1State) -> &'static str {
    match s {
        Farm1State::Open => "S1",
        Farm1State::Wait => "S2",
        Farm1State::Lockout => "S3",
    }
}

const fn event_number(e: Farm1Event) -> u8 {
    match e {
        Farm1Event::E1 => 1,
        Farm1Event::E2 => 2,
        Farm1Event::E3 => 3,
        Farm1Event::E4 => 4,
        Farm1Event::E5 => 5,
        Farm1Event::E6 => 6,
        Farm1Event::E7 => 7,
        Farm1Event::E8 => 8,
        Farm1Event::E9 => 9,
        Farm1Event::E10 => 10,
        Farm1Event::E11 => 11,
    }
}

fn build_engine(c: &Map<String, Value>) -> (Farm1, VcTable<1, 0>) {
    assert_eq!(c["frame_target"], "tc");
    let scid = TcSpacecraftId::new(u16::try_from(num(&c["scid"])).unwrap()).unwrap();
    let vc_id = TcVcId::new(byte(&c["vcid"])).unwrap();
    let fecf = c["fecf"].as_bool().unwrap();
    let max_frame_len = 1024;
    let pc = PhysicalChannelConfig::new(max_frame_len, fecf).unwrap();
    let vcc = VcConfig::new(
        scid,
        vc_id,
        max_frame_len,
        SegmentHeaderUse::Absent(SecurityLayout::NONE),
    )
    .unwrap();
    let table = VcTable::<1, 0>::new(pc, &[vcc], &[]).unwrap();

    let w = c["window"].as_object().unwrap();
    let allowed = w["retransmission_allowed"].as_bool().unwrap();
    let width = u16::try_from(num(&w["w"])).unwrap();
    let window = if allowed {
        Farm1Window::retransmission_allowed(width).unwrap()
    } else {
        let pw = u16::try_from(num(&w["pw"])).unwrap();
        Farm1Window::retransmission_not_allowed(width, pw).unwrap()
    };
    let cfg = Farm1Config {
        vc_id,
        status: ClcwStatus::new(byte(&c["status_field"])).unwrap(),
        window,
    };
    let farm = Farm1::new(cfg, FrameSeqNum::new(byte(&c["v_r"])));
    (farm, table)
}

fn output_json(a: &Farm1Output, area: &[u8]) -> Value {
    match *a {
        Farm1Output::Deliver {
            kind,
            sequence_number,
            data,
        } => json!({"deliver": {
            "kind": match kind {
                FduKind::Ad => "AD",
                FduKind::Bd => "BD",
            },
            "ns": sequence_number.get(),
            "data_hex": hex::encode(data.slice(area).unwrap()),
        }}),
        Farm1Output::Notify(Farm1Notify::FrameDiscarded { event, state }) => json!({
            "event": "frame_discarded",
            "event_number": event_number(event),
            "state": state_name(state),
        }),
        Farm1Output::Notify(Farm1Notify::StateChanged { event, from, to }) => json!({
            "event": "state_changed",
            "event_number": event_number(event),
            "from": state_name(from),
            "to": state_name(to),
        }),
        Farm1Output::Notify(Farm1Notify::Unlocked) => json!({"event": "unlocked"}),
    }
}

fn clcw_json(clcw: Clcw) -> Value {
    let octets = clcw.to_octets();
    json!({
        "clcw": {
            "lockout": clcw.lockout,
            "wait": clcw.wait,
            "retransmit": clcw.retransmit,
            "farm_b_counter": clcw.farm_b_counter.get(),
            "n_r": clcw.report_value.get(),
            "cop_in_effect": clcw.cop_in_effect.get(),
            "vcid": clcw.vc_id.get(),
            "status_field": clcw.status.get(),
            "no_rf_available": clcw.no_rf_available,
            "no_bit_lock": clcw.no_bit_lock,
        },
        "clcw_hex": hex::encode(&octets),
    })
}

fn load(name: &str) -> ScenarioFile {
    let path = ccsds_testkit::vectors_dir()
        .join("cop1/scenarios")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    let Ok(VectorFile::EngineScenario(file)) = VectorFile::from_json(&text) else {
        panic!("{name}: not an engine scenario file");
    };
    assert_eq!(file.engine, "farm1");
    file
}

fn run_file(name: &str) -> (usize, Vec<String>) {
    let file = load(name);
    let (mut run, mut failures) = (0_usize, Vec::new());
    for scenario in &file.resolve().unwrap() {
        if scenario.scenario.superseded.is_some() {
            // A superseded case is kept for the record and not run (TV-021).
            continue;
        }
        run = run.saturating_add(1);
        let (mut engine, table) = build_engine(scenario.config);
        for (i, step) in scenario.steps.iter().enumerate() {
            let (key, v) = step.input.iter().next().unwrap();
            let empty = Map::new();
            let v = v.as_object().unwrap_or(&empty);
            let now = Instant::from_micros(step.at_us);
            let mut area = [0_u8; 2048];
            let got: Vec<Value> = if key == "query" {
                assert_eq!(engine.lockout_flag(), engine.state() == Farm1State::Lockout);
                assert_eq!(engine.wait_flag(), engine.state() == Farm1State::Wait);
                vec![clcw_json(engine.clcw())]
            } else {
                let before = engine;
                let res = match key.as_str() {
                    "frame" => {
                        let bytes = hex::decode(v["frame_hex"].as_str().unwrap()).unwrap();
                        let buffer_available = v["buffer_available"].as_bool().unwrap();
                        check_frame(&bytes, &table, DecodeMode::Lenient)
                            .map_err(|r| r.error())
                            .and_then(|checked| checked.into_view().into_plain(NoSecurity))
                            .and_then(|plain| {
                                engine.step(
                                    Farm1Input::from_tc(&plain, buffer_available),
                                    now,
                                    &mut area,
                                )
                            })
                    }
                    "invalid_frame" => engine.step(Farm1Input::InvalidFrame, now, &mut area),
                    "buffer_released" => engine.step(Farm1Input::BufferReleased, now, &mut area),
                    "set_physical_flags" => engine.step(
                        Farm1Input::SetPhysicalFlags {
                            no_rf_available: v["no_rf_available"].as_bool().unwrap(),
                            no_bit_lock: v["no_bit_lock"].as_bool().unwrap(),
                        },
                        now,
                        &mut area,
                    ),
                    other => panic!("unknown input {other}"),
                };
                match res {
                    Ok((next, actions)) => {
                        engine = next;
                        actions.iter().map(|a| output_json(a, &area)).collect()
                    }
                    Err(e) => {
                        assert_eq!(engine, before, "error changed FARM-1 state");
                        vec![json!({"error": e.kind().name()})]
                    }
                }
            };
            let want: Vec<Value> = step.expect.iter().cloned().map(Value::Object).collect();
            let mut problems = Vec::new();
            if got != want {
                problems.push(format!(
                    "outputs\n      got  {}\n      want {}",
                    Value::Array(got),
                    Value::Array(want)
                ));
            }
            if let Some(want_state) = &step.expect_state {
                let got_state = state_name(engine.state());
                if got_state != want_state {
                    problems.push(format!("state {got_state} want {want_state}"));
                }
            }
            if !problems.is_empty() {
                failures.push(format!(
                    "{} step {i} {}: {}",
                    scenario.scenario.id,
                    Value::Object(step.input.clone()),
                    problems.join("; ")
                ));
                break;
            }
        }
    }
    (run, failures)
}

#[test]
fn farm1_scenarios() {
    // req: COP-002, COP-004, COP-005, COP-006, COP-030, COP-031, COP-032, COP-033, COP-034, COP-035, COP-036, COP-037, TV-010, TV-011, TV-012
    let mut all = Vec::new();
    let mut total = 0_usize;
    for name in FILES {
        let (count, failures) = run_file(name);
        total = total.saturating_add(count);
        all.extend(failures.into_iter().map(|f| format!("{name}: {f}")));
    }
    assert!(total > 0, "no FARM-1 scenarios ran");
    assert!(
        all.is_empty(),
        "{} of {total} scenarios failed:\n{}",
        all.len(),
        all.join("\n")
    );
}
