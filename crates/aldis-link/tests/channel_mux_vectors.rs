//! Runs the `ChannelMux` conformance scenarios of `test-vectors/link/send/` against
//! `ChannelMux::step` (LNK-003, LNK-030…LNK-036, LNK-076, LNK-082, TV-010…TV-012, TV-023).
//! Every step's outputs must match exactly; an unknown input fails.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test-only harness: malformed vectors must fail loudly (RS-018)"
)]

use aldis_aos::{
    AosEdition, AosPhysicalChannelConfig, AosVirtualChannelConfig, DataFieldContent as AosContent,
};
use aldis_core::ids::{MapId, SpacecraftId, VcId};
use aldis_core::security::SecurityLayout;
use aldis_core::{Error, ErrorKind, field};
use aldis_link::common::Qos;
use aldis_link::mux::{
    AosChannel, AosVc, ChannelMux, ChannelMuxConfig, Cop, FrameClass, Fsh, MuxInput, MuxOutput,
    MuxProtocol, Offer, Scope, TmChannel, TmOffer, TmVc, UslpChannel, UslpOffer, UslpVc, VcConfig,
};
use aldis_link::policy::{MuxPolicy, Weight};
use aldis_link::protocol::{Aos, Route, Tm, Uslp};
use aldis_testkit::{ScenarioFile, VectorFile, hex};
use aldis_tm::{
    DataFieldContent, FirstHeaderPointer, TmPhysicalChannelConfig, TmVirtualChannelConfig,
};
use aldis_uslp::{
    OcfUse, PhysicalChannelConfig as UslpPhysicalChannelConfig, SecurityScope, SourceOrDestination,
    TransferFrameType, VcConfig as UslpVcConfig, VcParams, VcfCountLen,
};
use serde_json::{Map, Value, json};

const FILES: [&str; 3] = [
    "link/send/channel_mux_tm.json",
    "link/send/channel_mux_aos.json",
    "link/send/channel_mux_uslp.json",
];

/// The VCs and the frame length of the engines under test.
const V: usize = 8;
const F: usize = 64;

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v} is not a number"))
}

fn small(v: &Value) -> u8 {
    u8::try_from(num(v)).unwrap()
}

fn frame_len(c: &Map<String, Value>) -> usize {
    usize::try_from(num(&c["frame_len"])).unwrap()
}

fn fecf(c: &Map<String, Value>) -> bool {
    c["fecf"].as_bool().unwrap()
}

fn insert_zone_len(c: &Map<String, Value>) -> usize {
    c.get("insert_zone_len")
        .map_or(0, |n| usize::try_from(num(n)).unwrap())
}

fn octets(c: &Map<String, Value>, key: &str) -> Option<Vec<u8>> {
    c.get(key)
        .map(|v| hex::decode(v.as_str().unwrap()).unwrap())
}

fn ocf(c: &Map<String, Value>, key: &str) -> Option<[u8; 4]> {
    octets(c, key).map(|o| o.try_into().unwrap())
}

fn policy(c: &Map<String, Value>) -> MuxPolicy {
    match c["policy"]["kind"].as_str().unwrap() {
        "fixed_priority" => MuxPolicy::FixedPriority,
        "round_robin" => MuxPolicy::RoundRobin,
        "weighted_round_robin" => MuxPolicy::WeightedRoundRobin,
        other => panic!("unknown policy {other}"),
    }
}

/// The VC of `c`'s entry `v`, with the multiplexing parameters every protocol has.
fn vc<P: MuxProtocol>(v: &Value, params: P::VcParams) -> VcConfig<P> {
    let c = v.as_object().unwrap();
    VcConfig::<P>::new(params)
        .with_priority(small(&c["priority"]))
        .with_weight(Weight::new(u16::try_from(num(&c["weight"])).unwrap()).unwrap())
}

/// The Security Header and Trailer lengths of the entry `c`.
fn security(c: &Map<String, Value>) -> SecurityLayout {
    let get = |k: &str| c.get(k).map_or(0, |n| usize::try_from(num(n)).unwrap());
    SecurityLayout::new(get("sec_header_len"), get("sec_trailer_len")).unwrap()
}

/// A protocol of the scenarios, with its configuration from a scenario's `config`.
trait Proto: MuxProtocol {
    /// The configuration; COP-1 is in effect on the USLP VCs whose entry has `"cop": true`.
    fn config(c: &Map<String, Value>) -> ChannelMuxConfig<Self, V>;
    /// The default MAP and `QoS` of VC `vcid` (USLP).
    fn route(_: &Map<String, Value>, _: u8) -> Option<Route> {
        None
    }
    /// The metadata of an offer of the scenario's members: those the protocol has. A route or a
    /// COP-1 block that TM or AOS frames cannot have is the step's error (`InvalidField`).
    fn meta(
        pointer: Option<u16>,
        route: Option<Route>,
        cop: Option<Cop>,
    ) -> Result<Self::OfferMeta, Error>;
}

/// `InvalidField` for a route or a COP-1 block, which a protocol without them refuses (LNK-076).
const fn refuse_route_and_cop(route: Option<Route>, cop: Option<Cop>) -> Result<(), Error> {
    if route.is_some() {
        Err(Error::new(ErrorKind::InvalidField).with_field(field::MAP_ID))
    } else if cop.is_some() {
        Err(Error::new(ErrorKind::InvalidField).with_field(field::COP_IN_EFFECT))
    } else {
        Ok(())
    }
}

fn finish<P: MuxProtocol>(
    c: &Map<String, Value>,
    channel: P::Channel,
    vcs: &[VcConfig<P>],
) -> ChannelMuxConfig<P, V> {
    let config = ChannelMuxConfig::<P, V>::new(channel, policy(c), vcs).unwrap();
    if insert_zone_len(c) > 0 {
        let fill = octets(c, "insert_init_hex").unwrap();
        config.with_insert_zone_fill(fill[0]).unwrap()
    } else {
        config
    }
}

impl Proto for Tm {
    fn config(c: &Map<String, Value>) -> ChannelMuxConfig<Self, V> {
        let physical = TmPhysicalChannelConfig::new(frame_len(c), fecf(c)).unwrap();
        let mut channel = TmChannel::new(
            physical,
            SpacecraftId::<10>::new(u16::try_from(num(&c["scid"])).unwrap()).unwrap(),
            VcId::<3>::new(small(&c["oid_vc"])).unwrap(),
        );
        channel.mc_ocf = ocf(c, "mc_ocf_init_hex");
        channel.mc_fsh = octets(c, "mc_fsh_init_hex").map(|d| Fsh::new(&d).unwrap());
        let vcs: Vec<_> = c["vcs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                let o = v.as_object().unwrap();
                let mut config = TmVirtualChannelConfig::new(
                    VcId::<3>::new(small(&o["vcid"])).unwrap(),
                    match o["role"].as_str().unwrap() {
                        "packets" => DataFieldContent::Packets,
                        "vca" => DataFieldContent::VcaSdu,
                        other => panic!("unknown role {other}"),
                    },
                )
                .with_security(security(o));
                let ocf = ocf(o, "ocf_init_hex");
                let fsh = octets(o, "fsh_init_hex").map(|d| Fsh::new(&d).unwrap());
                if ocf.is_some() {
                    config = config.with_ocf();
                }
                if let Some(fsh) = &fsh {
                    config = config.with_fsh(fsh.fsh_len().unwrap());
                }
                let mut params = TmVc::new(config);
                if let Some(ocf) = ocf {
                    params = params.with_initial_ocf(ocf).unwrap();
                }
                if let Some(fsh) = fsh {
                    params = params.with_initial_fsh(fsh).unwrap();
                }
                vc::<Self>(v, params)
            })
            .collect();
        finish(c, channel, &vcs)
    }

    fn meta(
        pointer: Option<u16>,
        route: Option<Route>,
        cop: Option<Cop>,
    ) -> Result<TmOffer, Error> {
        refuse_route_and_cop(route, cop)?;
        Ok(TmOffer {
            pointer: pointer.map(FirstHeaderPointer::try_from).transpose()?,
        })
    }
}

impl Proto for Aos {
    fn config(c: &Map<String, Value>) -> ChannelMuxConfig<Self, V> {
        let physical = AosPhysicalChannelConfig::new(
            frame_len(c),
            c["fhec"].as_bool().unwrap(),
            insert_zone_len(c),
            fecf(c),
            AosEdition::Issue5,
        )
        .unwrap();
        let channel = AosChannel::new(
            physical,
            SpacecraftId::<10>::new(u16::try_from(num(&c["scid"])).unwrap()).unwrap(),
            c["cycle_in_use"].as_bool().unwrap(),
        )
        .unwrap();
        let vcs: Vec<_> = c["vcs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                let o = v.as_object().unwrap();
                let mut config = AosVirtualChannelConfig::new(
                    SpacecraftId::<10>::new(u16::try_from(num(&c["scid"])).unwrap()).unwrap(),
                    VcId::<6>::new(small(&o["vcid"])).unwrap(),
                    AosContent::VcaSdu,
                )
                .unwrap()
                .with_security(security(o));
                let ocf = ocf(o, "ocf_init_hex");
                if ocf.is_some() {
                    config = config.with_ocf();
                }
                let mut params = AosVc::new(config);
                if let Some(ocf) = ocf {
                    params = params.with_initial_ocf(ocf).unwrap();
                }
                vc::<Self>(v, params)
            })
            .collect();
        finish(c, channel, &vcs)
    }

    fn meta(_: Option<u16>, route: Option<Route>, cop: Option<Cop>) -> Result<(), Error> {
        refuse_route_and_cop(route, cop)
    }
}

fn vc_entry(c: &Map<String, Value>, vcid: u8) -> &Map<String, Value> {
    c["vcs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_object().unwrap())
        .find(|v| small(&v["vcid"]) == vcid)
        .unwrap()
}

fn qos(name: &str) -> Qos {
    match name {
        "sequence_controlled" => Qos::SequenceControlled,
        "expedited" => Qos::Expedited,
        other => panic!("unknown qos {other}"),
    }
}

impl Proto for Uslp {
    fn config(c: &Map<String, Value>) -> ChannelMuxConfig<Self, V> {
        let physical = UslpPhysicalChannelConfig::new(
            TransferFrameType::Fixed,
            frame_len(c),
            insert_zone_len(c),
            fecf(c),
        )
        .unwrap();
        let scid = SpacecraftId::<16>::new(u16::try_from(num(&c["scid"])).unwrap()).unwrap();
        let mc_ocf = ocf(c, "mc_ocf_init_hex");
        let channel = UslpChannel::new(
            physical,
            scid,
            SourceOrDestination::from_bit(num(&c["source_or_destination"]) == 1),
            VcfCountLen::new(small(&c["oid"]["vcf_len"])).unwrap(),
            mc_ocf,
        )
        .unwrap();
        let vcs: Vec<_> = c["vcs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                let o = v.as_object().unwrap();
                let mut codec = VcParams::new(TransferFrameType::Fixed);
                codec.vcf_count_len_sequence = VcfCountLen::new(small(&o["vcf_len_sc"])).unwrap();
                codec.vcf_count_len_expedited = VcfCountLen::new(small(&o["vcf_len_exp"])).unwrap();
                codec.security = SecurityScope::Vc(security(o));
                if mc_ocf.is_some() {
                    codec.ocf = OcfUse::Required;
                }
                let config =
                    UslpVcConfig::new(scid, VcId::<6>::new(small(&o["vcid"])).unwrap(), codec)
                        .unwrap();
                let params = UslpVc::new(
                    config,
                    MapId::<4>::new(small(&o["map_id"])).unwrap(),
                    qos(o["qos"].as_str().unwrap()),
                    o.get("cop").and_then(Value::as_bool).unwrap_or(false),
                )
                .unwrap();
                vc::<Self>(v, params)
            })
            .collect();
        finish(c, channel, &vcs)
    }

    fn route(c: &Map<String, Value>, vcid: u8) -> Option<Route> {
        let o = vc_entry(c, vcid);
        Some(Route {
            map: MapId::<4>::new(small(&o["map_id"])).unwrap(),
            qos: qos(o["qos"].as_str().unwrap()),
        })
    }

    fn meta(_: Option<u16>, route: Option<Route>, cop: Option<Cop>) -> Result<UslpOffer, Error> {
        Ok(UslpOffer { route, cop })
    }
}

/// The scope of an input; a VCID the protocol cannot hold names no VC the engine has, so the
/// step is `UnknownChannel` (LNK-033), which `early` takes.
fn scope<P: Proto>(v: &Value, early: &mut Option<Error>) -> Scope<P::Vc> {
    match v["scope"].as_str().unwrap() {
        "mc" => Scope::Mc,
        "vc" => P::Vc::try_from(small(&v["vc"])).map_or_else(
            |_| {
                *early = Some(Error::new(ErrorKind::UnknownChannel));
                Scope::Mc
            },
            Scope::Vc,
        ),
        other => panic!("unknown scope {other}"),
    }
}

fn range(r: aldis_core::engine::OutRange) -> Value {
    json!([r.start(), r.end()])
}

fn output<P: Proto>(o: &MuxOutput<P>, area: &[u8]) -> Value {
    match o {
        MuxOutput::Transmit(t) => json!({"transmit": {
            "kind": match t.class { FrameClass::Data => "data", FrameClass::Oid => "oid" },
            "vc": Into::<u8>::into(t.vc),
            "frame_hex": hex::encode(t.frame.slice(area).unwrap()),
            "security_header": range(t.security_header),
            "data": range(t.data),
            "security_trailer": range(t.security_trailer),
        }}),
        MuxOutput::InsertSduRepeated => json!({"notify": {"kind": "InsertSduRepeated"}}),
        MuxOutput::Discarded { octets } => {
            json!({"notify": {"kind": "Discarded", "octets": octets}})
        }
    }
}

fn run_scenario<P: Proto>(scenario: &aldis_testkit::ResolvedScenario<'_>) -> Vec<String> {
    let mut engine = ChannelMux::<P, V, F>::new(P::config(scenario.config)).unwrap();
    let mut config = scenario.config.clone();
    let mut area = vec![0xEE_u8; F];
    for (i, step) in scenario.steps.iter().enumerate() {
        let (key, v) = step.input.iter().next().unwrap();
        let field;
        let data;
        let mut early = None;
        let input = match key.as_str() {
            "offer" => {
                field = hex::decode(v["field_hex"].as_str().unwrap()).unwrap();
                let vcid = small(&v["vc"]);
                let named = v.get("map").is_some() || v.get("qos").is_some();
                // TM and AOS have no default route: a `map` key is a route they refuse.
                let route = named.then(|| {
                    let d = P::route(&config, vcid);
                    Route {
                        map: v
                            .get("map")
                            .map_or_else(|| d.unwrap().map, |m| MapId::<4>::new(small(m)).unwrap()),
                        qos: v.get("qos").map_or_else(
                            || d.map_or(Qos::SequenceControlled, |d| d.qos),
                            |q| qos(q.as_str().unwrap()),
                        ),
                    }
                });
                // A combination `Cop::new` refuses (732.1 Table 4-1) is the step's error.
                let cop = v.get("cop").and_then(|c| {
                    Cop::new(
                        num(&c["vcf_count"]),
                        aldis_core::BypassFlag::from_bit(num(&c["bypass"]) == 1),
                        aldis_core::ControlCommandFlag::from_bit(num(&c["protocol_control"]) == 1),
                    )
                    .map_err(|e| early = Some(e))
                    .ok()
                });
                let pointer = v.get("fhp").map(|p| u16::try_from(num(p)).unwrap());
                let meta = P::meta(pointer, route, cop).unwrap_or_else(|e| {
                    early = early.or(Some(e));
                    <P::OfferMeta>::default()
                });
                // A VCID the protocol cannot hold names no configured VC (LNK-076).
                let vc = P::Vc::try_from(vcid).unwrap_or_else(|_| {
                    early = Some(Error::new(ErrorKind::UnknownChannel));
                    P::Vc::try_from(0).unwrap()
                });
                MuxInput::Offer(Offer {
                    vc,
                    field: &field,
                    meta,
                })
            }
            "opportunity" => MuxInput::Opportunity,
            "set_ocf" => MuxInput::SetOcf {
                scope: scope::<P>(v, &mut early),
                ocf: hex::decode(v["ocf_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            },
            "set_fsh" => {
                data = hex::decode(v["data_hex"].as_str().unwrap()).unwrap();
                MuxInput::SetFsh {
                    scope: scope::<P>(v, &mut early),
                    data: &data,
                }
            }
            "set_insert" => {
                data = hex::decode(v["data_hex"].as_str().unwrap()).unwrap();
                MuxInput::SetInsert(&data)
            }
            "reconfigure" => {
                config.clone_from(v["config"].as_object().unwrap());
                MuxInput::Reconfigure(P::config(&config))
            }
            other => panic!("unknown input {other}"),
        };
        area.fill(0xEE);
        let stepped = early.map_or_else(|| engine.step(input, area.as_mut_slice()), Err);
        let got: Vec<Value> = match stepped {
            Ok(actions) => actions.iter().map(|o| output(o, &area)).collect(),
            Err(e) => {
                let mut v = Map::new();
                v.insert("error".to_owned(), json!(e.kind().name()));
                if let Some(f) = e.field() {
                    v.insert("field".to_owned(), json!(f.name()));
                }
                vec![Value::Object(v)]
            }
        };
        let want: Vec<Value> = step.expect.iter().cloned().map(Value::Object).collect();
        if got != want {
            return vec![format!(
                "{} step {i} {}:\n      got  {}\n      want {}",
                scenario.scenario.id,
                Value::Object(step.input.clone()),
                Value::Array(got),
                Value::Array(want)
            )];
        }
    }
    Vec::new()
}

fn run_file(name: &str) -> (usize, Vec<String>) {
    let path = aldis_testkit::vectors_dir().join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    let Ok(VectorFile::EngineScenario(parsed)) = VectorFile::from_json(&text) else {
        panic!("{name}: not an engine scenario file");
    };
    let file: ScenarioFile = parsed;
    assert_eq!(file.engine, "channel-mux");
    let resolved = file.resolve().unwrap();
    let mut failures = Vec::new();
    let mut run = 0;
    for scenario in &resolved {
        if scenario.scenario.superseded.is_some() {
            // A superseded case is kept for the record and not run (TV-021).
            continue;
        }
        run = usize::saturating_add(run, 1);
        failures.extend(match scenario.config["protocol"].as_str().unwrap() {
            "tm" => run_scenario::<Tm>(scenario),
            "aos" => run_scenario::<Aos>(scenario),
            "uslp" => run_scenario::<Uslp>(scenario),
            other => panic!("no engine for {other}"),
        });
    }
    (run, failures)
}

#[test]
fn the_channel_mux_scenarios_match_exactly() {
    // req: LNK-003, LNK-030, LNK-031, LNK-032, LNK-033, LNK-034, LNK-035, LNK-036, LNK-076, LNK-082, TV-012
    let mut failures = Vec::new();
    let mut run = 0;
    for name in FILES {
        let (n, f) = run_file(name);
        run += n;
        failures.extend(f);
    }
    assert!(run >= 40, "only {run} scenarios ran");
    assert!(
        failures.is_empty(),
        "{} failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
