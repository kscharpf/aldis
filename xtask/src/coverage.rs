//! Coverage gate (VER-024): 100 % of regions, functions, lines, and branches for the crates in
//! [`gated`], measured with `cargo llvm-cov --branch` on the pinned tooling nightly (RS-002).
//!
//! Test modules carry `#[cfg_attr(coverage_nightly, coverage(off))]`, so only library code is
//! measured. Uncovered code is justified in `coverage-waivers.toml`; the gate accepts a crate
//! only if every miss is waived there. The crates in [`REPORTED`] are measured and reported the
//! same way but not gated: VER-024 covers Layers 0–2, and `aldis-ffi` is above them (M2 plan
//! D16).

use std::fmt::Write as _;
use std::process::Command;

use serde_json::Value;

use crate::repo;

/// Crates gated: the crates of Layers 0–2 with code, derived ([`crate::layers::gated`], VER-024).
use crate::layers::gated;

/// Crates measured and reported, not gated (M2 plan D16).
pub const REPORTED: &[&str] = &["aldis-ffi"];

/// The four metrics reported by `llvm-cov`, in report order.
const METRICS: &[&str] = &["regions", "functions", "lines", "branches"];

/// Waived misses per metric for one crate, from `coverage-waivers.toml`.
///
/// The file is a list of `[[waiver]]` tables with `crate`, `metric`, `count`, and
/// `justification` keys; it is parsed here line by line to avoid a TOML dependency.
fn waivers(krate: &str) -> Result<[u64; 4], String> {
    let path = repo::root().join("coverage-waivers.toml");
    let text = repo::read(&path)?;
    let mut out = [0_u64; 4];
    let mut entries: Vec<Vec<(String, String)>> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[waiver]]" {
            entries.push(Vec::new());
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("coverage-waivers.toml:{}: expected `key = value`", n + 1))?;
        let value = value.trim();
        let clean_val = if let Some(rest) = value.strip_prefix('"') {
            rest.split_once('"')
                .map(|(s, _)| s)
                .ok_or_else(|| format!("coverage-waivers.toml:{}: unterminated string", n + 1))?
        } else {
            value.split('#').next().unwrap_or("").trim()
        };
        let entry = entries.last_mut().ok_or_else(|| {
            format!(
                "coverage-waivers.toml:{}: key outside a [[waiver]] table",
                n + 1
            )
        })?;
        entry.push((key.trim().to_owned(), clean_val.to_owned()));
    }
    for entry in &entries {
        let get = |k: &str| {
            entry
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| format!("coverage-waivers.toml: a [[waiver]] has no `{k}`"))
        };
        if get("justification")?.is_empty() {
            return Err("coverage-waivers.toml: empty justification".to_owned());
        }
        let target_crate = get("crate")?;
        if !gated()?.contains(&target_crate) {
            return Err(format!(
                "coverage-waivers.toml: unknown or ungated crate `{target_crate}`"
            ));
        }
        if target_crate != krate {
            continue;
        }
        let metric = get("metric")?;
        let i = METRICS
            .iter()
            .position(|m| *m == metric)
            .ok_or_else(|| format!("coverage-waivers.toml: unknown metric `{metric}`"))?;
        let count: u64 = get("count")?
            .parse()
            .map_err(|e| format!("coverage-waivers.toml: count: {e}"))?;
        if let Some(slot) = out.get_mut(i) {
            *slot += count;
        }
    }
    Ok(out)
}

fn count(summary: &Value, metric: &str, key: &str) -> u64 {
    summary
        .get(metric)
        .and_then(|m| m.get(key))
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

/// The crates that `-p <crate>` arguments name, each once, in order.
fn packages<'a>(args: &[&'a str]) -> Result<Vec<&'a str>, String> {
    let mut named: Vec<&str> = Vec::new();
    let mut rest = args;
    // bound: each pass consumes two words of `rest`.
    while let [flag, tail @ ..] = rest {
        let ("-p", [krate, tail @ ..]) = (*flag, tail) else {
            return Err("usage: cargo xtask coverage [-p <crate>]...".into());
        };
        if !named.contains(krate) {
            named.push(krate);
        }
        rest = tail;
    }
    Ok(named)
}

/// The gated and the reported crates among `named`, or an error that lists the measured crates
/// for a name that is neither.
fn measured<'a>(
    named: &[&'a str],
    gated: &[&'a str],
    reported: &[&'a str],
) -> Result<(Vec<&'a str>, Vec<&'a str>), String> {
    if let Some(bad) = named
        .iter()
        .find(|n| !gated.contains(n) && !reported.contains(n))
    {
        return Err(format!(
            "coverage: `{bad}` is not measured; the crates are: {}",
            gated
                .iter()
                .chain(reported)
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let pick = |crates: &[&'a str]| -> Vec<&'a str> {
        named
            .iter()
            .copied()
            .filter(|n| crates.contains(n))
            .collect()
    };
    Ok((pick(gated), pick(reported)))
}

/// `xtask coverage [-p <crate>]...`: the gate for every crate, or for the crates named. With
/// `ALDIS_COVERAGE_SHRINK=1` (`xtask check --full` sets it; set it by hand to run `coverage -p
/// <crate>` alone) it lowers a waiver count to the
/// measured misses when those are fewer ([`shrink_waiver`]); it never raises one.
pub fn main(args: &[&str]) -> Result<usize, String> {
    let shrink = std::env::var("ALDIS_COVERAGE_SHRINK").is_ok_and(|v| v == "1");
    let named = packages(args)?;
    if named.is_empty() {
        return run_selected(&gated()?, REPORTED, shrink);
    }
    let (gated, reported) = measured(&named, &gated()?, REPORTED)?;
    run_selected(&gated, &reported, shrink)
}

/// `text` (the contents of `coverage-waivers.toml`) with the `count` of the one waiver of
/// `krate` and `metric` lowered to `missed`, and the old count; `None` when nothing changes:
/// the count is not above `missed` (a count below it is never raised: an increase can hide a
/// newly uncovered reachable line, VER-024, and is a reviewed edit), or the crate and metric
/// have no waiver or several. Only the `count = N` line changes.
fn shrink_waiver(text: &str, krate: &str, metric: &str, missed: u64) -> Option<(String, u64)> {
    let value = |line: &str, key: &str| {
        let (k, v) = line.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"').to_owned())
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut found: Option<(usize, u64)> = None;
    let mut entries = 0;
    let mut start = 0;
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == "[[waiver]]" || i + 1 == lines.len() {
            let end = if i + 1 == lines.len() && line.trim() != "[[waiver]]" {
                i + 1
            } else {
                i
            };
            let body = lines.get(start..end).unwrap_or(&[]);
            let get = |key: &str| body.iter().find_map(|l| value(l, key));
            if get("crate").as_deref() == Some(krate) && get("metric").as_deref() == Some(metric) {
                entries += 1;
                let at = body.iter().position(|l| value(l, "count").is_some());
                let old = get("count").and_then(|c| c.split('#').next()?.trim().parse().ok());
                found = at.zip(old).map(|(a, o)| (start + a, o));
            }
            start = i;
        }
    }
    let (at, old) = found.filter(|_| entries == 1)?;
    if old <= missed {
        return None;
    }
    let line = lines.get(at)?;
    let digits = line.split_once('=')?.1.trim_start();
    let tail = digits.trim_start_matches(|c: char| c.is_ascii_digit());
    let indent_end = line.find('=')?;
    let new_line = format!("{}= {missed}{tail}", line.get(..indent_end)?);
    let mut out: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
    *out.get_mut(at)? = new_line;
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    Some((joined, old))
}

/// `text` (`coverage-waivers.toml`) with every waiver of `krate` that exceeds the measured
/// `missed` lowered, the waivers as they now stand, and what to print. Changes nothing when a
/// metric misses more than it waives: that stays a failure and a reviewed edit.
fn shrink_text(
    text: &str,
    krate: &str,
    missed: [u64; 4],
    mut waived: [u64; 4],
) -> (String, [u64; 4], Vec<String>) {
    let mut text = text.to_owned();
    let mut notes = Vec::new();
    if missed.iter().zip(waived).any(|(m, w)| *m > w) {
        return (text, waived, notes);
    }
    let before = waived;
    for (i, metric) in METRICS.iter().enumerate() {
        let (Some(&m), Some(&w), Some(slot)) = (missed.get(i), before.get(i), waived.get_mut(i))
        else {
            continue;
        };
        if let Some((new, old)) = shrink_waiver(&text, krate, metric, m) {
            let more = if m == 0 {
                "remove the entry or rewrite its justification"
            } else {
                "update its justification if its prose sums"
            };
            notes.push(format!(
                "shrunk: coverage-waivers.toml {krate} {metric} count {old} -> {m}; {more}; \
                 commit it"
            ));
            text = new;
            *slot = m;
        } else if m < w {
            notes.push(format!(
                "not shrunk: {krate} {metric} has {w} waived and {m} missed but not exactly \
                 one waiver entry; lower the count by hand"
            ));
        }
    }
    (text, waived, notes)
}

/// With `ALDIS_COVERAGE_SHRINK=1`, applies [`shrink_text`] to `coverage-waivers.toml`, prints
/// the notes, and returns the waivers as they now stand.
fn shrink_file(krate: &str, missed: [u64; 4], waived: [u64; 4]) -> Result<[u64; 4], String> {
    let path = repo::root().join("coverage-waivers.toml");
    let text = repo::read(&path)?;
    let (new, waived, notes) = shrink_text(&text, krate, missed, waived);
    for n in &notes {
        println!("{n}");
    }
    if new != text {
        std::fs::write(&path, new).map_err(|e| format!("{}: {e}", repo::rel(&path)))?;
    }
    Ok(waived)
}

/// The crates that `xtask check --full` measures for a change to the crates `names` (directories
/// of `crates/`): those, or `None` for every crate. Every crate when `aldis-core` is among them,
/// since every crate builds on it, and when a name is no measured crate (`aldis-testkit`, a
/// facade): its tests reach code that the gate measures in other crates, so a scoped run could
/// pass where the whole run fails. `names` empty is every crate as well.
pub fn select(names: &[String], gated: &[&str], reported: &[&str]) -> Option<Vec<String>> {
    let measured = |n: &String| gated.contains(&n.as_str()) || reported.contains(&n.as_str());
    if names.is_empty() || names.iter().any(|n| n == "aldis-core" || !measured(n)) {
        return None;
    }
    Some(
        gated
            .iter()
            .chain(reported)
            .filter(|c| names.iter().any(|n| n == *c))
            .map(|c| (*c).to_owned())
            .collect(),
    )
}

fn run_selected(gated: &[&str], reported: &[&str], shrink: bool) -> Result<usize, String> {
    let nightly = repo::tooling_nightly()?;
    let out_dir = repo::root().join("target/spec");
    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let cov_dir = repo::root().join("target/llvm-cov-target");

    let mut problems = 0;
    for krate in gated {
        problems += check_crate(krate, &nightly, &out_dir, &cov_dir, true, shrink)?;
    }
    for krate in reported {
        check_crate(krate, &nightly, &out_dir, &cov_dir, false, false)?;
    }
    Ok(problems)
}

fn check_crate(
    krate: &str,
    nightly: &str,
    out_dir: &std::path::Path,
    cov_dir: &std::path::Path,
    gated: bool,
    shrink: bool,
) -> Result<usize, String> {
    // Objects left by an older build or a previous crate in the loop are still passed to
    // `llvm-cov` and would bleed into this crate's report, so each crate starts clean.
    if cov_dir.exists() {
        std::fs::remove_dir_all(cov_dir).map_err(|e| format!("{}: {e}", repo::rel(cov_dir)))?;
    }
    let json = out_dir.join(format!("coverage-{krate}.json"));
    let status = Command::new("rustup")
        .args(["run", nightly, "cargo", "llvm-cov", "-p", krate])
        .args(["--all-features", "--branch", "--json", "--summary-only"])
        .arg("--output-path")
        .arg(&json)
        .current_dir(repo::root())
        .status()
        .map_err(|e| format!("cargo llvm-cov: {e} (install cargo-llvm-cov >= 0.9)"))?;
    if !status.success() {
        return Err(format!("cargo llvm-cov -p {krate} failed"));
    }
    let report: Value = serde_json::from_str(&repo::read(&json)?)
        .map_err(|e| format!("{}: {e}", repo::rel(&json)))?;
    let data = report
        .pointer("/data/0")
        .ok_or_else(|| format!("{}: no data", repo::rel(&json)))?;
    let mut waived = if gated { waivers(krate)? } else { [0; 4] };

    let status = if gated {
        "gated at 100 %"
    } else {
        "reported, not gated (M2 plan D16)"
    };
    let mut md = format!(
        "# Coverage — `{krate}` (VER-024)\n\n\
         `cargo llvm-cov --branch` on `{nightly}`; test modules excluded; {status}.\n\n\
         | File | Regions | Functions | Lines | Branches |\n|---|---:|---:|---:|---:|\n"
    );
    let cell = |s: &Value, m: &str| format!("{}/{}", count(s, m, "covered"), count(s, m, "count"));
    let prefix = format!("crates/{krate}/");
    let mut matched_files = 0_usize;
    let mut covered_totals = [0_u64; 4];
    let mut count_totals = [0_u64; 4];
    for file in data
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = file.get("filename").and_then(Value::as_str).unwrap_or("?");
        let name = repo::rel(std::path::Path::new(name));
        if !name.starts_with(&prefix) {
            continue;
        }
        matched_files += 1;
        let s = file.get("summary").unwrap_or(&Value::Null);
        for (i, m) in METRICS.iter().enumerate() {
            covered_totals[i] += count(s, m, "covered");
            count_totals[i] += count(s, m, "count");
        }
        let cells: Vec<String> = METRICS.iter().map(|m| cell(s, m)).collect();
        writeln!(md, "| `{name}` | {} |", cells.join(" | ")).expect("write to String");
    }
    if matched_files == 0 {
        return Err(format!(
            "VER-024 {krate}: no source files matched `{prefix}` in {}",
            repo::rel(&json)
        ));
    }
    let cells: Vec<String> = (0..METRICS.len())
        .map(|i| format!("{}/{}", covered_totals[i], count_totals[i]))
        .collect();
    writeln!(md, "| **total** | {} |", cells.join(" | ")).expect("write to String");

    if gated && shrink {
        let missed: [u64; 4] =
            std::array::from_fn(|i| count_totals[i].saturating_sub(covered_totals[i]));
        waived = shrink_file(krate, missed, waived)?;
    }
    let (mut problems, line) = judge(krate, covered_totals, count_totals, waived, gated);
    // An instrumentation without branch data (old cargo-llvm-cov or stable rustc) would
    // pass the branch gate vacuously.
    if count_totals[3] == 0 {
        println!(
            "error: VER-024 {krate}: no branch data; needs cargo-llvm-cov >= 0.9 and {nightly}"
        );
        problems += 1;
    }
    println!("{line}");
    if gated && problems > 0 {
        // The profile data of this crate's run is still in `cov_dir`: the next crate wipes it.
        match uncovered(krate, nightly, out_dir) {
            Ok(ranges) if ranges.is_empty() => println!(
                "uncovered {krate}: no missed line or branch; the misses are regions or \
                 functions (see the report)"
            ),
            Ok(ranges) => {
                println!("uncovered {krate} (includes misses that coverage-waivers.toml waives):");
                for r in ranges {
                    println!("  {r}");
                }
            }
            Err(e) => println!("uncovered {krate}: cannot list: {e}"),
        }
    }
    let file = out_dir.join(format!("coverage-{krate}.md"));
    std::fs::write(&file, md).map_err(|e| e.to_string())?;
    println!("coverage report: {}", repo::rel(&file));
    Ok(problems)
}

/// The lines and branches of `krate` that its tests missed, as `path:first-last (lines)` and
/// `path:line (branch)`, from the LCOV report of the profile data its run just left.
fn uncovered(krate: &str, nightly: &str, out_dir: &std::path::Path) -> Result<Vec<String>, String> {
    let lcov = out_dir.join(format!("coverage-{krate}.lcov"));
    let status = Command::new("rustup")
        .args([
            "run", nightly, "cargo", "llvm-cov", "report", "--branch", "--lcov",
        ])
        .arg("--output-path")
        .arg(&lcov)
        .current_dir(repo::root())
        .status()
        .map_err(|e| format!("cargo llvm-cov report: {e}"))?;
    if !status.success() {
        return Err("cargo llvm-cov report failed".into());
    }
    Ok(missed(&repo::read(&lcov)?, &format!("crates/{krate}/")))
}

/// The missed lines and branches in the LCOV text `lcov` for the files under `prefix`
/// (repository-relative), consecutive lines joined into ranges, in file and line order.
fn missed(lcov: &str, prefix: &str) -> Vec<String> {
    fn ranges(path: &str, lines: &[u32], what: &str, out: &mut Vec<String>) {
        let mut lines = lines.to_vec();
        lines.sort_unstable();
        lines.dedup();
        let mut i = 0;
        // bound: `i` grows by at least one per pass and `lines` is finite.
        while let Some(&first) = lines.get(i) {
            let mut last = first;
            i += 1;
            // bound: `i` grows by one per pass and stops at the end of `lines`.
            while lines.get(i) == Some(&(last + 1)) {
                last += 1;
                i += 1;
            }
            out.push(if last == first {
                format!("{path}:{first} ({what})")
            } else {
                format!("{path}:{first}-{last} ({what})")
            });
        }
    }
    let mut out = Vec::new();
    let mut file: Option<String> = None;
    let mut lines: Vec<u32> = Vec::new();
    let mut branches: Vec<u32> = Vec::new();
    for rec in lcov.lines() {
        if let Some(sf) = rec.strip_prefix("SF:") {
            let name = repo::rel(std::path::Path::new(sf));
            file = name.starts_with(prefix).then_some(name);
        } else if rec == "end_of_record" {
            if let Some(path) = file.take() {
                ranges(&path, &lines, "lines", &mut out);
                ranges(&path, &branches, "branch", &mut out);
            }
            lines.clear();
            branches.clear();
        } else if file.is_some() {
            if let Some(da) = rec.strip_prefix("DA:") {
                let mut f = da.split(',');
                if let (Some(n), Some("0")) = (f.next(), f.next()) {
                    lines.extend(n.parse::<u32>());
                }
            } else if let Some(br) = rec.strip_prefix("BRDA:") {
                // BRDA:<line>,<block>,<branch>,<taken>; `-` is a branch never reached.
                let f: Vec<&str> = br.split(',').collect();
                if let (Some(n), Some(&("-" | "0"))) = (f.first(), f.get(3)) {
                    branches.extend(n.parse::<u32>());
                }
            }
        }
    }
    out
}

/// The summary line of a crate and, when it is `gated`, the number of metrics whose misses
/// differ from the waived count.
fn judge(
    krate: &str,
    covered_totals: [u64; 4],
    count_totals: [u64; 4],
    waived: [u64; 4],
    gated: bool,
) -> (usize, String) {
    let mut problems = 0;
    let mut line = format!(
        "coverage {krate}{}:",
        if gated { "" } else { " (reported)" }
    );
    for (i, (metric, allowed)) in METRICS.iter().zip(waived).enumerate() {
        let total = count_totals[i];
        let missed = total.saturating_sub(covered_totals[i]);
        write!(line, " {metric} {missed}/{total} missed").expect("write to String");
        if allowed > 0 {
            write!(line, " ({allowed} waived)").expect("write to String");
        }
        if !gated {
            continue;
        }
        if missed > allowed {
            println!(
                "error: VER-024 {krate} {metric}: {missed} missed, {allowed} waived; \
                 see target/spec/coverage-{krate}.md"
            );
            problems += 1;
        }
        if missed < allowed {
            println!(
                "error: VER-024 {krate} {metric}: {allowed} waived but only {missed} missed; \
                 shrink the waiver: run \
                 `ALDIS_COVERAGE_SHRINK=1 cargo xtask coverage -p {krate}` and commit the result"
            );
            problems += 1;
        }
    }
    (problems, line)
}

#[cfg(test)]
mod tests {
    use super::{measured, missed, packages, select, shrink_text, shrink_waiver};

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }

    const GATED: [&str; 3] = ["aldis-core", "aldis-spp", "aldis-tm"];

    #[test]
    fn a_change_selects_its_own_crates() {
        // req: VER-068
        let sel = |n: &[&str]| select(&names(n), &GATED, &["aldis-ffi"]);
        assert_eq!(sel(&["aldis-spp"]), Some(names(&["aldis-spp"])));
        assert_eq!(
            sel(&["aldis-tm", "aldis-spp", "aldis-ffi"]),
            Some(names(&["aldis-spp", "aldis-tm", "aldis-ffi"]))
        );
    }

    #[test]
    fn a_change_that_may_reach_other_crates_selects_them_all() {
        // req: VER-068
        let sel = |n: &[&str]| select(&names(n), &GATED, &["aldis-ffi"]);
        // `aldis-core` is under every crate; `aldis-testkit` is no measured crate, so a scoped
        // run could pass where the whole run fails; nothing named is every crate too.
        assert_eq!(sel(&["aldis-core"]), None);
        assert_eq!(sel(&["aldis-spp", "aldis-testkit"]), None);
        assert_eq!(sel(&["aldis-testkit"]), None);
        assert_eq!(sel(&[]), None);
    }

    #[test]
    fn packages_are_named_with_dash_p_once() {
        // req: VER-070
        assert_eq!(packages(&[]), Ok(vec![]));
        assert_eq!(
            packages(&["-p", "aldis-spp", "-p", "aldis-tm", "-p", "aldis-spp"]),
            Ok(vec!["aldis-spp", "aldis-tm"])
        );
        assert!(packages(&["-p"]).is_err());
        assert!(packages(&["aldis-spp"]).is_err());
        assert!(packages(&["-p", "aldis-spp", "--all"]).is_err());
    }

    #[test]
    fn an_unmeasured_crate_is_refused_with_the_measured_ones_listed() {
        // req: VER-070
        let ok = measured(&["aldis-tm", "aldis-ffi"], &GATED, &["aldis-ffi"]);
        assert_eq!(ok, Ok((vec!["aldis-tm"], vec!["aldis-ffi"])));
        let err = measured(&["aldis-testkit"], &GATED, &["aldis-ffi"]).unwrap_err();
        assert!(
            err.contains("`aldis-testkit`")
                && err.contains("aldis-core, aldis-spp, aldis-tm, aldis-ffi"),
            "{err}"
        );
    }

    #[test]
    fn missed_lines_and_branches_print_as_ranges() {
        // req: VER-070
        let lcov = "\
SF:crates/aldis-spp/src/view.rs
DA:10,3
DA:11,0
DA:12,0
DA:13,0
DA:20,0
DA:21,5
BRDA:30,0,0,2
BRDA:30,0,1,-
BRDA:31,0,0,0
end_of_record
SF:crates/aldis-tm/src/view.rs
DA:1,0
end_of_record
SF:crates/aldis-spp/src/secondary.rs
DA:5,1
end_of_record
";
        assert_eq!(
            missed(lcov, "crates/aldis-spp/"),
            [
                "crates/aldis-spp/src/view.rs:11-13 (lines)",
                "crates/aldis-spp/src/view.rs:20 (lines)",
                "crates/aldis-spp/src/view.rs:30-31 (branch)",
            ]
        );
        assert_eq!(missed(lcov, "crates/aldis-core/"), <[String; 0]>::default());
    }

    const WAIVERS: &str = "# header\n\n[[waiver]]\ncrate = \"aldis-a\"\nmetric = \"regions\"\n\
        count = 5\njustification = \"count = 9 stays\"\n\n[[waiver]]\ncrate = \"aldis-a\"\n\
        metric = \"lines\"\ncount = 2 # why\njustification = \"x\"\n";

    #[test]
    fn a_waiver_above_the_misses_shrinks_and_only_its_count_line_changes() {
        // req: VER-024
        let (new, old) = shrink_waiver(WAIVERS, "aldis-a", "regions", 3).unwrap();
        assert_eq!(old, 5);
        assert_eq!(new, WAIVERS.replacen("count = 5\n", "count = 3\n", 1));
        let (new, old) = shrink_waiver(WAIVERS, "aldis-a", "lines", 0).unwrap();
        assert_eq!(
            (old, new),
            (2, WAIVERS.replacen("count = 2 # why", "count = 0 # why", 1))
        );
    }

    #[test]
    fn a_waiver_equal_to_the_misses_is_left_alone() {
        // req: VER-024
        assert_eq!(shrink_waiver(WAIVERS, "aldis-a", "regions", 5), None);
    }

    #[test]
    fn a_waiver_below_the_misses_is_never_raised() {
        // req: VER-024
        assert_eq!(shrink_waiver(WAIVERS, "aldis-a", "regions", 6), None);
        assert_eq!(shrink_waiver(WAIVERS, "aldis-a", "branches", 0), None);
        assert_eq!(shrink_waiver(WAIVERS, "aldis-b", "regions", 0), None);
    }

    #[test]
    fn nothing_is_written_while_any_metric_of_the_crate_is_over_its_waiver() {
        // req: VER-024
        // regions 3 < 5 would shrink, but lines 3 > 2 does not: the text stays as it is.
        let (text, waived, notes) = shrink_text(WAIVERS, "aldis-a", [3, 0, 3, 0], [5, 0, 2, 0]);
        assert_eq!(
            (text.as_str(), waived, notes.len()),
            (WAIVERS, [5, 0, 2, 0], 0)
        );
        let (text, waived, notes) = shrink_text(WAIVERS, "aldis-a", [3, 0, 2, 0], [5, 0, 2, 0]);
        assert_eq!(waived, [3, 0, 2, 0]);
        assert_ne!(text, WAIVERS);
        assert!(notes[0].contains("update its justification"), "{notes:?}");
        let (_, _, notes) = shrink_text(WAIVERS, "aldis-a", [5, 0, 0, 0], [5, 0, 2, 0]);
        assert!(notes[0].contains("remove the entry"), "{notes:?}");
    }

    #[test]
    fn several_entries_for_a_metric_are_reported_and_left_alone() {
        // req: VER-024
        let two = format!(
            "{WAIVERS}\n[[waiver]]\ncrate = \"aldis-a\"\nmetric = \"regions\"\ncount = 1\njustification = \"y\"\n"
        );
        let (text, _, notes) = shrink_text(&two, "aldis-a", [0, 0, 2, 0], [6, 0, 2, 0]);
        assert_eq!(text, two);
        assert!(notes[0].contains("by hand"), "{notes:?}");
    }
}
