//! Requirement tables in `docs/` (00-introduction.md §5) and `xtask spec-lint`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

use crate::md::{scan_ids, tables};
use crate::repo;

/// One requirement row.
#[derive(Debug, Clone)]
pub struct Requirement {
    pub id: String,
    pub area: String,
    pub number: u16,
    pub doc: String,
    pub line: usize,
    pub text: String,
    pub source: String,
    pub verif: String,
}

/// Requirement areas deferred to a later release, as `(area, release)` (00-introduction.md §5.3).
/// Their requirements stay in the tables and in `trace --scope`, but the unscoped `trace`
/// (the v1 trace) leaves them out and reports how many it left out.
pub const DEFERRED_AREAS: [(&str, &str); 2] = [("FW", "later"), ("CPP", "Phase 3")];

/// Whether a requirement of `area` belongs to v1 (not in [`DEFERRED_AREAS`]).
pub fn in_v1(area: &str) -> bool {
    !DEFERRED_AREAS.iter().any(|(a, _)| *a == area)
}

/// The entries of [`DEFERRED_AREAS`] that name no area of the area table.
fn unknown_deferred(areas: &BTreeSet<String>) -> Vec<String> {
    DEFERRED_AREAS
        .iter()
        .filter(|(a, _)| !areas.contains(*a))
        .map(|(a, _)| {
            format!("xtask/src/spec.rs: `DEFERRED_AREAS` names {a}, which is not an area")
        })
        .collect()
}

/// The parsed specification.
pub struct Spec {
    /// Area code → document paths relative to `docs/` (from 00-introduction.md §5.2).
    pub areas: BTreeMap<String, Vec<String>>,
    pub requirements: BTreeMap<String, Requirement>,
    /// Error kind names from the catalogue (03-api-model.md §9).
    pub error_kinds: BTreeSet<String>,
    /// Problems found while loading (duplicates, malformed rows, …).
    pub problems: Vec<String>,
}

const REQ_HEADER: [&str; 4] = ["ID", "Requirement", "Source", "Verif."];

fn strip_code(s: &str) -> String {
    s.trim().trim_matches('`').to_owned()
}

/// All Markdown link targets in a cell, without anchors.
fn link_targets(cell: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = cell;
    while let Some(start) = rest.find("](") {
        let after = &rest[start + 2..];
        let Some(end) = after.find(')') else { break };
        out.push(
            after[..end]
                .split('#')
                .next()
                .unwrap_or_default()
                .to_owned(),
        );
        rest = &after[end..];
    }
    out
}

impl Spec {
    /// Loads areas, requirements, and error kinds.
    pub fn load() -> Result<Self, String> {
        let docs = repo::root().join("docs");
        let mut problems = Vec::new();

        let intro = repo::read(&docs.join("00-introduction.md"))?;
        let mut areas = BTreeMap::new();
        for t in tables(&intro) {
            if t.header == ["Area", "Document"] {
                for (_, row) in t.rows {
                    if let (Some(area), Some(cell)) = (row.first(), row.get(1)) {
                        areas.insert(area.clone(), link_targets(cell));
                    }
                }
            }
        }
        if areas.is_empty() {
            return Err("docs/00-introduction.md: no Area/Document table found".to_owned());
        }
        let area_set: BTreeSet<String> = areas.keys().cloned().collect();

        let mut requirements: BTreeMap<String, Requirement> = BTreeMap::new();
        for path in repo::files("docs", &["md"]) {
            let text = repo::read(&path)?;
            let doc = repo::rel(&path).trim_start_matches("docs/").to_owned();
            for t in tables(&text) {
                if t.header != REQ_HEADER {
                    continue;
                }
                for (line, row) in t.rows {
                    let at = format!("docs/{doc}:{line}");
                    let [id, req, source, verif] = row.as_slice() else {
                        problems.push(format!(
                            "{at}: requirement row has {} cells, expected 4",
                            row.len()
                        ));
                        continue;
                    };
                    let refs = scan_ids(id, &area_set);
                    let Some(r) = refs.first().filter(|r| r.id() == *id && refs.len() == 1) else {
                        problems.push(format!(
                            "{at}: {id:?} is not a valid requirement ID of a known area"
                        ));
                        continue;
                    };
                    if let Some(prev) = requirements.get(id) {
                        problems.push(format!(
                            "{at}: duplicate {id} (first at docs/{}:{})",
                            prev.doc, prev.line
                        ));
                        continue;
                    }
                    requirements.insert(
                        id.clone(),
                        Requirement {
                            id: id.clone(),
                            area: r.area.clone(),
                            number: r.number,
                            doc: doc.clone(),
                            line,
                            text: req.clone(),
                            source: source.clone(),
                            verif: verif.clone(),
                        },
                    );
                }
            }
        }

        let api = repo::read(&docs.join("03-api-model.md"))?;
        let mut error_kinds = BTreeSet::new();
        for t in tables(&api) {
            if t.header == ["Code", "Kind", "Meaning"] {
                for (_, row) in t.rows {
                    if let Some(kind) = row.get(1) {
                        error_kinds.insert(strip_code(kind));
                    }
                }
            }
        }
        if error_kinds.is_empty() {
            problems.push(
                "docs/03-api-model.md: error catalogue (Code/Kind/Meaning) not found".to_owned(),
            );
        }

        Ok(Self {
            areas,
            requirements,
            error_kinds,
            problems,
        })
    }

    /// Known area codes.
    pub fn area_set(&self) -> BTreeSet<String> {
        self.areas.keys().cloned().collect()
    }

    /// Expands an ID or range to the defined requirement IDs it covers.
    pub fn expand(&self, area: &str, from: u16, to: Option<u16>) -> Vec<String> {
        let to = to.unwrap_or(from);
        self.requirements
            .values()
            .filter(|r| r.area == area && (from..=to).contains(&r.number))
            .map(|r| r.id.clone())
            .collect()
    }
}

/// Extensions of C++ sources and headers (CPP-057).
pub const CPP_EXTENSIONS: &[&str] = &["hpp", "cpp", "h"];

/// Text files scanned for references to requirement IDs.
pub fn referencing_files() -> Vec<std::path::PathBuf> {
    let mut files = repo::files(
        ".",
        &["md", "rs", "json", "jsonl", "yml", "yaml", "toml", "py"],
    );
    // C++ sources and headers, so a C++ test cannot cite an undefined ID (CPP-057).
    files.extend(repo::files(".", CPP_EXTENSIONS));
    files.retain(|p| !repo::rel(p).starts_with("test-vectors/schema/"));
    files
}

/// The one form of a withdrawn requirement (00-introduction.md §5.2): the text starts
/// `Withdrawn: ` and a reason follows.
pub fn is_withdrawn(text: &str) -> bool {
    text.starts_with("Withdrawn:")
}

/// What is wrong with how `text` marks a requirement withdrawn, if it marks it so at all:
/// any marker other than `Withdrawn: <reason>` (`Deleted`, `**Withdrawn**`, `~~…~~`), or an
/// empty reason.
fn withdrawal_problem(text: &str) -> Option<&'static str> {
    if let Some(reason) = text.strip_prefix("Withdrawn:") {
        return reason
            .trim()
            .is_empty()
            .then_some("`Withdrawn:` needs a reason");
    }
    let lower = text
        .trim_start_matches(['*', '_', '~', ' '])
        .to_ascii_lowercase();
    (text.starts_with("~~") || lower.starts_with("withdrawn") || lower.starts_with("deleted"))
        .then_some("a withdrawn requirement starts `Withdrawn: <reason>`, in no other form")
}

fn check_verif(cell: &str) -> bool {
    cell == "—"
        || cell
            .split('/')
            .all(|t| matches!(t, "T" | "V" | "F" | "A" | "I" | "P"))
}

/// Problems with the open-issue table of `oi_doc` (the table headed `ID`, `Issue`): a row ID that
/// is not `OI-<digits>`, an ID used by two rows, and two rows with the same bold title at the
/// start of the Issue cell. Two pull requests that took the same number or wrote the same issue
/// meet here; the one that merges second renumbers its own row and its references.
fn oi_problems(oi_doc: &str) -> Vec<String> {
    let at = "docs/09-open-issues.md";
    let mut problems = Vec::new();
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut titles: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for table in tables(oi_doc) {
        if table.header.first().map(String::as_str) != Some("ID")
            || table.header.get(1).map(String::as_str) != Some("Issue")
        {
            continue;
        }
        for (line, row) in table.rows {
            let Some(id) = row.first() else {
                continue;
            };
            let well_formed = id
                .strip_prefix("OI-")
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
            if !well_formed {
                problems.push(format!("{at}:{line}: row ID {id:?} is not OI-<number>"));
            }
            if let Some(first) = ids.insert(id.clone(), line) {
                problems.push(format!(
                    "{at}:{line}: duplicate {id} (first at line {first}); the pull request that \
                     merges second renumbers its own row and its references"
                ));
            }
            let title = row
                .get(1)
                .and_then(|c| c.strip_prefix("**"))
                .and_then(|c| c.split_once("**"))
                .map(|(t, _)| t.trim().to_owned());
            if let Some(title) = title.filter(|t| !t.is_empty())
                && let Some((first, first_id)) = titles.insert(title.clone(), (line, id.clone()))
            {
                problems.push(format!(
                    "{at}:{line}: {id} repeats the title {title:?} of {first_id} (line {first}); \
                     keep one row"
                ));
            }
        }
    }
    problems
}

/// `xtask spec-lint`: structure of requirement tables and validity of every ID reference.
pub fn lint() -> Result<usize, String> {
    let spec = Spec::load()?;
    let mut problems = spec.problems.clone();
    let areas = spec.area_set();
    problems.extend(unknown_deferred(&areas));

    for r in spec.requirements.values() {
        let at = format!("docs/{}:{}", r.doc, r.line);
        let docs = spec.areas.get(&r.area).cloned().unwrap_or_default();
        if !docs.contains(&r.doc) {
            problems.push(format!(
                "{at}: {} is defined outside its area document(s) ({})",
                r.id,
                docs.join(", ")
            ));
        }
        if r.text.is_empty() || r.source.is_empty() {
            problems.push(format!(
                "{at}: {} has an empty Requirement or Source cell",
                r.id
            ));
        }
        if let Some(why) = withdrawal_problem(&r.text) {
            problems.push(format!("{at}: {}: {why}", r.id));
        }
        if !check_verif(&r.verif) {
            problems.push(format!(
                "{at}: {} has invalid Verif. {:?} (use T/V/F/A/I/P joined by '/', or —)",
                r.id, r.verif
            ));
        }
    }

    problems.extend(oi_problems(&repo::read(
        &repo::root().join("docs/09-open-issues.md"),
    )?));

    for path in referencing_files() {
        let text = repo::read(&path)?;
        for id in scan_ids(&text, &areas) {
            if !spec.requirements.contains_key(&id.id()) {
                problems.push(format!(
                    "{}:{}: reference to undefined requirement {}",
                    repo::rel(&path),
                    id.line,
                    id.id()
                ));
            }
        }
    }

    let out_dir = repo::root().join("target/spec");
    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let json: Vec<_> = spec
        .requirements
        .values()
        .map(|r| {
            json!({ "id": r.id, "doc": format!("docs/{}", r.doc), "line": r.line,
                         "requirement": r.text, "source": r.source, "verif": r.verif })
        })
        .collect();
    let body = serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("requirements.json"), body + "\n").map_err(|e| e.to_string())?;

    for p in &problems {
        println!("error: {p}");
    }
    println!(
        "spec-lint: {} requirements in {} areas, {} problem(s)",
        spec.requirements.len(),
        areas.len(),
        problems.len()
    );
    Ok(problems.len())
}

#[cfg(test)]
mod tests {
    #[test]
    fn deferred_areas_leave_v1_and_must_exist() {
        // req: VER-020
        use super::{in_v1, unknown_deferred};
        use std::collections::BTreeSet;
        assert!(!in_v1("FW") && !in_v1("CPP") && in_v1("LNK"));
        let areas: BTreeSet<String> = ["FW", "CPP"].iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(unknown_deferred(&areas), Vec::<String>::new());
        let fw_only: BTreeSet<String> = std::iter::once("FW".to_owned()).collect();
        assert_eq!(unknown_deferred(&fw_only).len(), 1);
    }

    use super::{is_withdrawn, oi_problems, withdrawal_problem};

    fn table(rows: &[&str]) -> String {
        let mut t = "| ID | Issue | Status |\n|---|---|---|\n".to_owned();
        for r in rows {
            t.push_str(r);
            t.push('\n');
        }
        t
    }

    #[test]
    fn oi_table_passes() {
        let doc = table(&["| OI-01 | **A.** x | Open |", "| OI-02 | **B.** y | Open |"]);
        assert_eq!(oi_problems(&doc), Vec::<String>::new());
    }

    #[test]
    fn oi_duplicate_id_names_both_rows() {
        let doc = table(&["| OI-07 | **A.** x | Open |", "| OI-07 | **B.** y | Open |"]);
        let p = oi_problems(&doc);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].contains("duplicate OI-07") && p[0].contains("first at line 3"),
            "{p:?}"
        );
    }

    #[test]
    fn oi_same_title_names_both_rows() {
        let doc = table(&["| OI-07 | **A.** x | Open |", "| OI-08 | **A.** y | Open |"]);
        let p = oi_problems(&doc);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("OI-08") && p[0].contains("OI-07"), "{p:?}");
    }

    #[test]
    fn oi_malformed_id_fails() {
        for id in ["OI-6x", "0I-67", "OI 67", "OI-", "OI-a1"] {
            let doc = table(&[&format!("| {id} | **A.** x | Open |")]);
            assert_eq!(oi_problems(&doc).len(), 1, "{id}");
        }
    }

    #[test]
    fn other_tables_are_ignored() {
        let doc = "| X | Y |\n|---|---|\n| a | **T** |\n| b | **T** |\n";
        assert_eq!(oi_problems(doc), Vec::<String>::new());
    }

    #[test]
    fn one_withdrawn_form() {
        assert!(is_withdrawn("Withdrawn: replaced by X-001."));
        assert!(!is_withdrawn("Deleted"));
        assert!(!is_withdrawn("withdrawn: x"));
        assert!(!is_withdrawn("The frame SHALL be withdrawn: never."));
        assert_eq!(withdrawal_problem("Withdrawn: replaced by X-001."), None);
        assert_eq!(
            withdrawal_problem("The frame SHALL carry a Deleted flag."),
            None
        );
        for bad in [
            "**Deleted**",
            "Deleted",
            "withdrawn",
            "Withdrawn",
            "**Withdrawn** 2026",
            "~~The frame SHALL.~~",
            "Withdrawn:",
            "Withdrawn:   ",
        ] {
            assert!(withdrawal_problem(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn verif_column_accepts_known_letters_including_proof() {
        // req: VER-020
        use super::check_verif;
        for ok in [
            "—", "T", "V", "F", "A", "I", "P", "V/P", "T/P", "A/F/P", "T/V/P",
        ] {
            assert!(check_verif(ok), "{ok}");
        }
        for bad in ["", "X", "T, P", "P/", "/P", "T//P", "p"] {
            assert!(!check_verif(bad), "{bad}");
        }
    }
}
