//! `xtask trace`: requirement → verification artefact matrix (VER-020).
//!
//! Artefacts are collected from `// req: <IDs>` annotations in Rust sources (including the
//! reference application in `refapp/` and the cross-checks in `crosscheck/`) and in the C++
//! sources and headers under `cpp/` (labelled `test (C++)`, CPP-057), the `requirements` fields of test vectors and of
//! golden-trace headers (`refapp/golden/*.jsonl`, docs/reference-application.md §7.2), and
//! the analysis and inspection records, one file each in `docs/verification/records/`
//! ([`crate::records`]), and the table [`CHECK_REQUIREMENTS`] of what a check of
//! `cargo xtask verify` establishes (VER-020; docs/verification/analysis-records.md).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ccsds_testkit::VectorFile;
use serde_json::json;

use crate::md::{scan_ids, tables};
use crate::repo;
use crate::spec::{CPP_EXTENSIONS, DEFERRED_AREAS, Spec, in_v1, is_withdrawn};

fn add(
    map: &mut BTreeMap<String, BTreeSet<String>>,
    spec: &Spec,
    ids: &[crate::md::IdRef],
    artefact: &str,
) {
    for r in ids {
        for id in spec.expand(&r.area, r.number, r.range_end) {
            map.entry(id).or_default().insert(artefact.to_owned());
        }
    }
}

/// Artefact label of a `// req:` annotation in a C++ source or header (CPP-057).
const CPP_LABEL: &str = "test (C++)";

/// The `// req:` annotations of a C++ source: 1-based line and the text after `// req:`.
fn req_annotations(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .filter_map(|(n, line)| line.split_once("// req:").map(|(_, ids)| (n + 1, ids)))
}

/// The requirements a check of `cargo xtask verify` establishes with no judgement of a person:
/// the check, a name or a prefix ending in `-` for the checks of each target, and the
/// requirement IDs or ranges. The check, its record in the run, and this trace are the evidence;
/// no prose record repeats them (VER-020, OI-63).
pub const CHECK_REQUIREMENTS: [(&str, &str); 17] = [
    (
        "refapp",
        "APP-102…APP-104, APP-106, APP-107, APP-153, APP-154",
    ),
    ("header", "CABI-001…CABI-003, CABI-030, CABI-072, VER-050"),
    (
        "layers",
        "GEN-001…GEN-004, GEN-031, GEN-032, GEN-070, VER-002, VER-031, APP-168",
    ),
    ("no-std-", "GEN-005"),
    ("features", "GEN-008, GEN-009"),
    ("clippy", "VER-001, VER-002, GEN-070, GEN-071"),
    ("deny", "VER-003"),
    ("fmt", "VER-004"),
    (
        "spec",
        "VER-020, VER-024, VER-066, VER-072, TV-023, TV-024, APP-108",
    ),
    ("coverage", "VER-024"),
    ("big-endian", "VER-030, GEN-007"),
    ("stack", "VER-011"),
    ("shell", "VER-071"),
    ("ffi-miri", "VER-026, GEN-071"),
    ("ffi-miri-lib", "VER-026, GEN-071"),
    ("c-sanitizers", "VER-026"),
    (
        "verus",
        "API-011, API-014, API-019, API-020, API-023, API-032, API-070, API-073, API-074, \
         CMN-030, CMN-031, \
         COP-001, COP-012, COP-015, \
         GEN-020, GEN-024, GEN-050, GEN-051, GEN-053, \
         SPP-001, SPP-002, SPP-003, SPP-004, SPP-009, \
         SYNC-021, SYNC-022, SYNC-023, SYNC-025, \
         TIME-003, TIME-010, TIME-011, TIME-012",
    ),
];

/// Collects artefacts for every requirement.
fn artefacts(spec: &Spec) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let areas = spec.area_set();
    let mut map = BTreeMap::new();

    for dir in [
        "crates",
        "xtask",
        "fuzz",
        "exerciser",
        "refapp",
        "crosscheck",
    ] {
        for path in repo::files(dir, &["rs"]) {
            // Kani harnesses (docs/verification/formal-verification.md) are labelled apart: no check
            // of the verification run proves them (OI-42).
            let kind = if dir == "fuzz" {
                "fuzz"
            } else if path.file_name().is_some_and(|f| f == "proofs.rs") {
                "proof"
            } else {
                "test"
            };
            let text = repo::read(&path)?;
            for (n, line) in text.lines().enumerate() {
                if let Some((_, ids)) = line.split_once("// req:") {
                    let refs = scan_ids(ids, &areas);
                    add(
                        &mut map,
                        spec,
                        &refs,
                        &format!("{kind} {}:{}", repo::rel(&path), n + 1),
                    );
                }
            }
        }
    }

    // C++ sources and headers of the native implementation (CPP-057).
    for path in repo::files("cpp", CPP_EXTENSIONS) {
        let text = repo::read(&path)?;
        for (line, ids) in req_annotations(&text) {
            let refs = scan_ids(ids, &areas);
            let artefact = format!("{CPP_LABEL} {}:{line}", repo::rel(&path));
            add(&mut map, spec, &refs, &artefact);
        }
    }

    for path in repo::files("test-vectors", &["json"]) {
        let rel = repo::rel(&path);
        if !crate::vectors::is_vector_file(&rel) {
            continue;
        }
        // A vector that no runner runs yet verifies nothing (the exemption of `consistency`).
        if crate::consistency::awaiting_runner(rel.strip_prefix("test-vectors/").unwrap_or(&rel)) {
            continue;
        }
        match VectorFile::from_json(&repo::read(&path)?) {
            Ok(VectorFile::Codec(f)) => {
                for c in f.cases.iter().filter(|c| c.superseded.is_none()) {
                    let refs = scan_ids(&c.requirements.join(" "), &areas);
                    add(&mut map, spec, &refs, &format!("vector {rel}#{}", c.id));
                }
            }
            Ok(VectorFile::EngineScenario(f)) => {
                for s in f.scenarios.iter().filter(|s| s.superseded.is_none()) {
                    let refs = scan_ids(&s.requirements.join(" "), &areas);
                    add(&mut map, spec, &refs, &format!("vector {rel}#{}", s.id));
                }
            }
            Err(e) => return Err(format!("{rel}: {e} (run `cargo xtask vectors validate`)")),
        }
    }

    for path in repo::files("refapp/golden", &["jsonl"]) {
        let rel = repo::rel(&path);
        let ids = golden_requirements(&repo::read(&path)?)
            .map_err(|e| format!("{rel}: {e} (run the refapp harness `check-golden`)"))?;
        let refs = scan_ids(&ids.join(" "), &areas);
        add(&mut map, spec, &refs, &format!("golden {rel}"));
    }

    for (check, ids) in CHECK_REQUIREMENTS {
        add(
            &mut map,
            spec,
            &scan_ids(ids, &areas),
            &format!("verify check `{check}`"),
        );
    }

    for record in crate::records::load(spec)? {
        let label = record.label();
        for id in record.ids {
            map.entry(id).or_default().insert(label.clone());
        }
    }
    Ok(map)
}

/// The `requirements` of a golden trace's header line (docs/reference-application.md §7.2).
fn golden_requirements(text: &str) -> Result<Vec<String>, String> {
    let header: serde_json::Value = serde_json::from_str(text.lines().next().unwrap_or_default())
        .map_err(|e| format!("header: {e}"))?;
    if header["kind"] != "header" {
        return Err("line 1 is not a header".to_owned());
    }
    header["requirements"]
        .as_array()
        .ok_or("header has no `requirements` array")?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "`requirements` must hold strings".to_owned())
        })
        .collect()
}

/// Requirement IDs in scope of a milestone: the exit-criteria table of `docs/milestones/<scope>-*.md`.
fn scope_ids(spec: &Spec, scope: &str) -> Result<BTreeSet<String>, String> {
    let file = repo::files("docs/milestones", &["md"])
        .into_iter()
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&format!("{scope}-")))
        })
        .ok_or_else(|| format!("no docs/milestones/{scope}-*.md"))?;
    let areas = spec.area_set();
    let mut ids = BTreeSet::new();
    for t in tables(&repo::read(&file)?) {
        // Further columns (e.g. results at the exit review) are allowed; only Criteria is read.
        if t.header
            .starts_with(&["Area".to_owned(), "Criteria".to_owned()])
        {
            for (_, row) in t.rows {
                for r in scan_ids(row.get(1).map_or("", String::as_str), &areas) {
                    ids.extend(spec.expand(&r.area, r.number, r.range_end));
                }
            }
        }
    }
    if ids.is_empty() {
        return Err(format!("{}: no Area/Criteria exit table", repo::rel(&file)));
    }
    // A withdrawn or deleted requirement (00-introduction.md §5.2) has nothing left to trace.
    ids.retain(|id| {
        spec.requirements
            .get(id)
            .is_none_or(|r| !is_withdrawn(&r.text))
    });
    Ok(ids)
}

/// The unscoped trace: the live (not withdrawn) v1 requirement IDs, the number of live
/// requirements of deferred areas, and the number of withdrawn rows (00-introduction.md §5.2).
fn unscoped_counts(spec: &Spec) -> (BTreeSet<String>, usize, usize) {
    let mut v1 = BTreeSet::new();
    let (mut deferred, mut withdrawn) = (0, 0);
    for r in spec.requirements.values() {
        if is_withdrawn(&r.text) {
            withdrawn += 1;
        } else if in_v1(&r.area) {
            v1.insert(r.id.clone());
        } else {
            deferred += 1;
        }
    }
    (v1, deferred, withdrawn)
}

/// Runs the trace. Returns the number of in-scope requirements without artefacts when
/// `strict`, otherwise 0.
pub fn run(scope: Option<&str>, strict: bool) -> Result<usize, String> {
    let spec = Spec::load()?;
    let arts = artefacts(&spec)?;
    let (v1, deferred, withdrawn) = unscoped_counts(&spec);
    let in_scope: BTreeSet<String> = match scope {
        Some(s) => scope_ids(&spec, s)?,
        None => v1,
    };
    let deferred = if scope.is_none() { deferred } else { 0 };

    let mut md = format!(
        "# Trace matrix{}\n\n| ID | Verif. | Status | Artefacts |\n|---|---|---|---|\n",
        scope.map_or_default(|s| format!(" — scope {s}"))
    );
    let mut rows = Vec::new();
    let mut untraced = Vec::new();
    for id in &in_scope {
        let r = &spec.requirements[id];
        let a = arts.get(id).cloned().unwrap_or_default();
        let status = if a.is_empty() { "untraced" } else { "traced" };
        if a.is_empty() {
            untraced.push(id.clone());
        }
        let list = a
            .iter()
            .map(|x| format!("`{x}`"))
            .collect::<Vec<_>>()
            .join("<br>");
        writeln!(md, "| {id} | {} | {status} | {list} |", r.verif).expect("write to String");
        rows.push(json!({ "id": id, "verif": r.verif, "status": status, "artefacts": a }));
    }

    let out = repo::root().join("target/spec");
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let name = scope.map_or_else(|| "trace".to_owned(), |s| format!("trace-{s}"));
    std::fs::write(out.join(format!("{name}.md")), md).map_err(|e| e.to_string())?;
    let body = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
    std::fs::write(out.join(format!("{name}.json")), body + "\n").map_err(|e| e.to_string())?;

    let traced = in_scope.len() - untraced.len();
    println!(
        "trace{}: {traced}/{} requirements traced; report: target/spec/{name}.md",
        scope.map_or_default(|s| format!(" --scope {s}")),
        in_scope.len()
    );
    if deferred > 0 {
        let areas: Vec<String> = DEFERRED_AREAS
            .iter()
            .map(|(a, r)| format!("{a} ({r})"))
            .collect();
        println!(
            "deferred, not counted: {deferred} requirements of {}",
            areas.join(", ")
        );
    }
    if scope.is_none() && withdrawn > 0 {
        println!("withdrawn, not counted: {withdrawn}");
    }
    if !untraced.is_empty() {
        println!("untraced: {}", untraced.join(", "));
    }
    Ok(if strict { untraced.len() } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::{CPP_LABEL, golden_requirements, req_annotations, scope_ids, unscoped_counts};
    use crate::md::{IdRef, scan_ids};
    use crate::spec::CPP_EXTENSIONS;

    #[test]
    fn cpp_annotations_are_traced() {
        // req: VER-020
        assert_eq!(CPP_LABEL, "test (C++)");
        assert_eq!(CPP_EXTENSIONS, ["hpp", "cpp", "h"]);
        let text =
            "TEST(Bytes, Reader) {\n    // req: CPP-031, GEN-013\n    EXPECT_TRUE(true);\n}\n";
        let found: Vec<(usize, &str)> = req_annotations(text).collect();
        assert_eq!(found, [(2, " CPP-031, GEN-013")]);
        let areas = ["CPP", "GEN"].iter().map(|a| (*a).to_owned()).collect();
        let ids: Vec<String> = scan_ids(found[0].1, &areas).iter().map(IdRef::id).collect();
        assert_eq!(ids, ["CPP-031", "GEN-013"]);
    }

    #[test]
    fn checks_name_checks_and_requirements() {
        // req: VER-020
        let spec = crate::spec::Spec::load().unwrap();
        let checks: Vec<String> = crate::verify::all_checks()
            .into_iter()
            .map(|c| c.name)
            .collect();
        for (name, ids) in super::CHECK_REQUIREMENTS {
            assert!(
                checks
                    .iter()
                    .any(|c| c == name || (name.ends_with('-') && c.starts_with(name))),
                "{name} is no check"
            );
            let refs = scan_ids(ids, &spec.area_set());
            assert!(!refs.is_empty(), "{name}");
            for r in refs {
                assert!(
                    !spec.expand(&r.area, r.number, r.range_end).is_empty(),
                    "{} is no requirement",
                    r.id()
                );
            }
        }
    }

    #[test]
    fn vectors_with_a_runner_are_evidence() {
        // req: VER-020
        assert!(!crate::consistency::awaiting_runner(
            "cop1/scenarios/fop1_table.json"
        ));
        assert!(!crate::consistency::awaiting_runner("tc/ad.json"));
    }

    #[test]
    fn withdrawn_requirements_are_not_traced() {
        // req: VER-020
        let spec = crate::spec::Spec::load().unwrap();
        let withdrawn: Vec<&String> = spec
            .requirements
            .values()
            .filter(|r| crate::spec::is_withdrawn(&r.text))
            .map(|r| &r.id)
            .collect();
        assert!(withdrawn.len() > 1, "the spec has withdrawn rows");
        let (v1, deferred, count) = unscoped_counts(&spec);
        assert!(withdrawn.iter().all(|w| !v1.contains(*w)));
        assert_eq!(count, withdrawn.len());
        assert_eq!(v1.len() + deferred + count, spec.requirements.len());
        // No milestone scope contains a withdrawn ID, even one its exit table names.
        for scope in ["m0", "m1", "m2", "m3", "m4", "m5", "m6"] {
            if let Ok(ids) = scope_ids(&spec, scope) {
                assert!(withdrawn.iter().all(|w| !ids.contains(*w)), "{scope}");
            }
        }
    }

    #[test]
    fn verus_check_matches_proof_method_requirements() {
        // req: VER-020
        let spec = crate::spec::Spec::load().unwrap();
        let (_, verus_ids) = super::CHECK_REQUIREMENTS
            .iter()
            .find(|(name, _)| *name == "verus")
            .expect("verus entry in CHECK_REQUIREMENTS");
        let in_check: std::collections::BTreeSet<String> = scan_ids(verus_ids, &spec.area_set())
            .into_iter()
            .flat_map(|r| spec.expand(&r.area, r.number, r.range_end))
            .collect();
        let marked_p: std::collections::BTreeSet<String> = spec
            .requirements
            .values()
            .filter(|r| r.verif.split('/').any(|m| m == "P"))
            .map(|r| r.id.clone())
            .collect();
        assert_eq!(
            in_check, marked_p,
            "CHECK_REQUIREMENTS[\"verus\"] must match the set of requirements with Verif. method P"
        );
    }

    #[test]
    fn golden_headers() {
        // req: APP-108
        let ok = "{\"kind\":\"header\",\"requirements\":[\"APP-080\",\"APP-081\"]}\n{\"t_us\":0}\n";
        assert_eq!(golden_requirements(ok).unwrap(), ["APP-080", "APP-081"]);
        assert!(golden_requirements("{\"kind\":\"unit_sent\"}\n").is_err());
        assert!(golden_requirements("{\"kind\":\"header\"}\n").is_err());
        assert!(golden_requirements("").is_err());
    }
}
