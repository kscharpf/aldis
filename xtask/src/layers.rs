//! `xtask layers`: crate dependency rules of docs/01-architecture.md §2.1.
//!
//! GEN-001  Layers 0–2: no third-party runtime (normal/build) dependencies.
//! GEN-002  A crate may depend only on lower layers (exception: ccsds-spp → ccsds-time).
//! GEN-003  ccsds-spp alone pulls in no frame-protocol crate.
//! GEN-004  Layer 3: third-party runtime dependencies only behind non-default features.
//! Tooling crates (std, dev-only) may be used by library crates only as dev-dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use serde_json::Value;

use crate::repo;

/// Layer of each library crate (docs/01-architecture.md §2).
pub const LAYERS: &[(&str, u8)] = &[
    ("ccsds-core", 0),
    ("ccsds-time", 1),
    ("ccsds-spp", 1),
    ("ccsds-epp", 1),
    ("ccsds-tm", 1),
    ("ccsds-tc", 1),
    ("ccsds-aos", 1),
    ("ccsds-uslp", 1),
    ("ccsds-sync", 1),
    ("ccsds-sdls", 1),
    ("ccsds-link", 2),
    ("ccsds-cop1", 2),
];

/// Every library crate in Layers 0–2 plus the `metal-ccsds` facade.
pub fn library_crates() -> Vec<&'static str> {
    LAYERS
        .iter()
        .map(|(name, _)| *name)
        .chain(core::iter::once("metal-ccsds"))
        .collect()
}

/// Every library crate in Layers 0–2, the `metal-ccsds` facade, and `ccsds-ffi`.
pub fn all_library_and_ffi_crates() -> Vec<&'static str> {
    LAYERS
        .iter()
        .map(|(name, _)| *name)
        .chain(["metal-ccsds", "ccsds-ffi"])
        .collect()
}
/// Whether a source file declares a function outside comments.
pub(crate) fn has_code(text: &str) -> bool {
    text.lines().map(str::trim_start).any(|l| {
        !l.starts_with("//") && (l.starts_with("fn ") || l.contains(" fn ") || l.contains("(fn "))
    })
}

/// The crates of Layers 0-2 whose `src/` declares a function, in `LAYERS` order: the crates
/// the coverage gate (VER-024), the `features` check (GEN-005), the nightly mutation run
/// (VER-025), and the exerciser (VER-010) cover. A skeleton joins when it gets code, with no
/// list to edit.
pub fn gated() -> Result<Vec<&'static str>, String> {
    let mut out = Vec::new();
    for (name, layer) in LAYERS {
        if *layer > 2 {
            continue;
        }
        let mut code = false;
        for file in repo::files(&format!("crates/{name}/src"), &["rs"]) {
            code |= has_code(&repo::read(&file)?);
        }
        if code {
            out.push(*name);
        }
    }
    Ok(out)
}

/// Boundary crates: they may depend on every layer, and nothing depends on them.
pub const BOUNDARY: &[&str] = &["metal-ccsds", "ccsds-ffi"];
const TOOLING: &[&str] = &["ccsds-testkit", "xtask"];
/// The GEN-002 exceptions: same-layer dependencies that are allowed.
pub const SAME_LAYER_ALLOWED: &[(&str, &str)] = &[("ccsds-spp", "ccsds-time")];
const FRAME_CRATES: &[&str] = &[
    "ccsds-tm",
    "ccsds-tc",
    "ccsds-aos",
    "ccsds-uslp",
    "ccsds-link",
    "ccsds-cop1",
];

struct Dep {
    name: String,
    dev: bool,
    optional: bool,
    default_feature: bool,
}

/// Dependency names transitively enabled by the package's `default` feature.
fn default_enabled_deps(features: &Value) -> BTreeSet<String> {
    let Some(table) = features.as_object() else {
        return BTreeSet::new();
    };
    let mut visited = BTreeSet::new();
    let mut deps = BTreeSet::new();
    let mut queue = Vec::new();
    if table.contains_key("default") {
        visited.insert("default".to_owned());
        queue.push("default".to_owned());
    }
    while let Some(feat) = queue.pop() {
        for entry in table
            .get(&feat)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if let Some(dep) = entry.strip_prefix("dep:") {
                deps.insert(dep.to_owned());
            } else if let Some((dep, _)) = entry.split_once('/') {
                if !dep.ends_with('?') {
                    deps.insert(dep.to_owned());
                    if table.contains_key(dep) && visited.insert(dep.to_owned()) {
                        queue.push(dep.to_owned());
                    }
                }
            } else if table.contains_key(entry) {
                if visited.insert(entry.to_owned()) {
                    queue.push(entry.to_owned());
                }
            } else {
                deps.insert(entry.to_owned());
            }
        }
    }
    deps
}

fn parse_deps(pkg: &Value) -> Vec<Dep> {
    let default_deps = default_enabled_deps(&pkg["features"]);
    pkg["dependencies"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| {
            let name = d["name"].as_str().unwrap_or_default().to_owned();
            let key = d["rename"].as_str().unwrap_or(name.as_str());
            Dep {
                default_feature: default_deps.contains(key),
                name,
                dev: d["kind"].as_str() == Some("dev"),
                optional: d["optional"].as_bool().unwrap_or(false),
            }
        })
        .collect()
}

fn workspace() -> Result<BTreeMap<String, Vec<Dep>>, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(crate::repo::root())
        .output()
        .map_err(|e| format!("cargo metadata: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let meta: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    let mut crates = BTreeMap::new();
    for p in meta["packages"].as_array().into_iter().flatten() {
        crates.insert(
            p["name"].as_str().unwrap_or_default().to_owned(),
            parse_deps(p),
        );
    }
    Ok(crates)
}

/// Checks the rules; returns the number of violations.
pub fn check() -> Result<usize, String> {
    let crates = workspace()?;
    let layer: BTreeMap<&str, u8> = LAYERS.iter().copied().collect();
    let mut errors = Vec::new();

    for (name, deps) in &crates {
        let name = name.as_str();
        if TOOLING.contains(&name) {
            continue;
        }
        if BOUNDARY.contains(&name) {
            for d in deps
                .iter()
                .filter(|d| !d.dev && TOOLING.contains(&d.name.as_str()))
            {
                errors.push(format!(
                    "{name} depends on tooling crate {} outside dev-dependencies",
                    d.name
                ));
            }
            continue;
        }
        let Some(&l) = layer.get(name) else {
            errors.push(format!("{name}: not assigned to a layer in xtask/src/layers.rs (update docs/01-architecture.md §2 too)"));
            continue;
        };
        for d in deps.iter().filter(|d| !d.dev) {
            let dn = d.name.as_str();
            if TOOLING.contains(&dn) {
                errors.push(format!(
                    "{name} depends on tooling crate {dn} outside dev-dependencies"
                ));
            } else if BOUNDARY.contains(&dn) {
                errors.push(format!("GEN-002 {name} depends on boundary crate {dn}"));
            } else if let Some(&dl) = layer.get(dn) {
                if dl > l || (dl == l && !SAME_LAYER_ALLOWED.contains(&(name, dn))) {
                    errors.push(format!("GEN-002 {name} (L{l}) depends on {dn} (L{dl})"));
                }
            } else if l <= 2 {
                errors.push(format!(
                    "GEN-001 {name} (L{l}) has third-party dependency {dn}"
                ));
            } else if !d.optional || d.default_feature {
                errors.push(format!(
                    "GEN-004 {name} (L{l}) has third-party dependency {dn} not gated behind a non-default feature"
                ));
            }
        }
    }

    // GEN-003: normal-dependency closure of ccsds-spp (all features).
    let mut closure = BTreeSet::new();
    let mut todo = vec!["ccsds-spp".to_owned()];
    while let Some(cur) = todo.pop() {
        for d in crates.get(&cur).into_iter().flatten().filter(|d| !d.dev) {
            if crates.contains_key(&d.name) && closure.insert(d.name.clone()) {
                todo.push(d.name.clone());
            }
        }
    }
    let bad: Vec<&str> = FRAME_CRATES
        .iter()
        .copied()
        .filter(|c| closure.contains(*c))
        .collect();
    if !bad.is_empty() {
        errors.push(format!(
            "GEN-003 ccsds-spp pulls in frame-protocol crates: {}",
            bad.join(", ")
        ));
    }

    for e in &errors {
        println!("error: {e}");
    }
    println!(
        "layers: {} workspace crate(s), {} violation(s)",
        crates.len(),
        errors.len()
    );
    Ok(errors.len())
}

#[cfg(test)]
mod tests {
    use super::{default_enabled_deps, parse_deps};
    use serde_json::json;

    #[test]
    fn feature_graph_and_renames() {
        // req: GEN-004
        let cases = [
            (json!({}), &[][..]),
            (json!({ "extra": ["dep:foo"] }), &[][..]),
            (
                json!({ "default": ["serde"], "serde": [], "json": ["dep:serde"] }),
                &[][..],
            ),
            (
                json!({ "default": ["serde"], "serde": ["dep:serde"] }),
                &["serde"][..],
            ),
            (
                json!({ "default": ["a/std", "b?/std", "chain"], "chain": ["dep:c", "unexpanded"] }),
                &["a", "c", "unexpanded"][..],
            ),
            (
                json!({ "default": ["x/std"], "x": ["dep:x", "dep:y"] }),
                &["x", "y"][..],
            ),
        ];
        for (features, expected) in cases {
            let got: Vec<String> = default_enabled_deps(&features).into_iter().collect();
            assert_eq!(got, expected, "features: {features}");
        }

        let pkg = json!({
            "features": {
                "default": ["net"],
                "net": ["dep:nal"]
            },
            "dependencies": [
                { "name": "embedded-nal", "rename": "nal", "optional": true, "kind": null },
                { "name": "other", "rename": null, "optional": true, "kind": null }
            ]
        });
        let deps = parse_deps(&pkg);
        assert_eq!(deps.len(), 2);
        assert!(deps[0].default_feature);
        assert!(!deps[1].default_feature);
    }

    #[test]
    fn workspace_crates_match_registry() {
        // req: GEN-001, GEN-002
        let manifest_path = crate::repo::root().join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest_path).unwrap();
        let doc = text.parse::<toml_edit::DocumentMut>().unwrap();
        let members = doc["workspace"]["members"].as_array().unwrap();
        let registered = super::all_library_and_ffi_crates();
        for item in members {
            let member = item.as_str().unwrap();
            if let Some(name) = member.strip_prefix("crates/") {
                if name == "ccsds-testkit" {
                    continue;
                }
                assert!(
                    registered.contains(&name),
                    "workspace crate `{name}` is missing from layers::LAYERS"
                );
            }
        }
    }
}
