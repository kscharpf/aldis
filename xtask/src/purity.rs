//! `xtask purity`: mechanical check of GEN-031 and GEN-032 (no clocks, I/O, or global mutable
//! state) over the library crates of Layers 0–2 and the `metal-ccsds` facade.
//!
//! Scans every `.rs` file under `crates/<name>/src/` for each crate of
//! [`crate::layers::library_crates`], skipping `#[cfg(test)]` and `#[cfg(kani)]` items and
//! modules, and fails on:
//! - `static mut`;
//! - any `static` item outside [`ALLOWED_IMMUTABLE_STATICS`] (immutable lookup tables);
//! - interior-mutable type identifiers ([`INTERIOR_MUTABLE_TYPES`]);
//! - `thread_local!` macro invocations;
//! - `extern` blocks (`extern {` or `extern "..." {`) and `extern crate std` / `alloc`;
//! - `std::` or `alloc::` paths.

use crate::layers::library_crates;
use crate::repo;
use crate::rs020::{Tok, tokens};

/// Files permitted to declare immutable `static` lookup tables (never `static mut`).
const ALLOWED_IMMUTABLE_STATICS: &[&str] = &["crates/ccsds-core/src/crc.rs"];

/// Type identifiers that provide interior mutability or synchronization state (GEN-031, GEN-032).
const INTERIOR_MUTABLE_TYPES: &[&str] = &[
    "Cell",
    "RefCell",
    "UnsafeCell",
    "SyncUnsafeCell",
    "AtomicBool",
    "AtomicI8",
    "AtomicI16",
    "AtomicI32",
    "AtomicI64",
    "AtomicIsize",
    "AtomicU8",
    "AtomicU16",
    "AtomicU32",
    "AtomicU64",
    "AtomicUsize",
    "AtomicPtr",
    "Mutex",
    "RwLock",
    "OnceLock",
    "LazyLock",
];

/// Runs `cargo xtask purity` over all Layers 0–2 crates and the `metal-ccsds` facade.
pub fn run() -> Result<usize, String> {
    let mut findings = Vec::new();
    for krate in library_crates() {
        let dir = format!("crates/{krate}/src");
        for path in repo::files(&dir, &["rs"]) {
            let rel = repo::rel(&path);
            let text = repo::read(&path)?;
            let allow_static = ALLOWED_IMMUTABLE_STATICS.contains(&rel.as_str());
            for (line, reason) in scan(&text, allow_static) {
                findings.push(format!("{rel}:{line}: {reason}"));
            }
        }
    }
    if findings.is_empty() {
        println!("purity: ok ({} crates checked)", library_crates().len());
        Ok(0)
    } else {
        for finding in &findings {
            eprintln!("purity: {finding}");
        }
        Ok(findings.len())
    }
}

/// Scans `src` for GEN-031/GEN-032 violations, returning `(1-based line, message)` pairs.
fn scan(src: &str, allow_immutable_static: bool) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut out = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        if is_test_or_kani_cfg(&toks, i) {
            i = skip_cfg_item(&toks, i);
            continue;
        }
        check_token(&toks, i, allow_immutable_static, &mut out);
        i += 1;
    }
    out
}

/// Checks token `i` for any forbidden construct and appends diagnostics to `out`.
fn check_token(
    toks: &[Tok],
    i: usize,
    allow_immutable_static: bool,
    out: &mut Vec<(usize, String)>,
) {
    let tok = &toks[i];
    let text = tok.text.as_str();
    let next = toks.get(i + 1).map(|t| t.text.as_str());
    let next2 = toks.get(i + 2).map(|t| t.text.as_str());

    if text == "static" {
        if next == Some("mut") {
            out.push((tok.line, "forbidden `static mut` (GEN-031)".to_owned()));
        } else if !is_lifetime_static(toks, i) && !allow_immutable_static {
            out.push((
                tok.line,
                "forbidden `static` item outside immutable-table allowlist (GEN-031)".to_owned(),
            ));
        }
        return;
    }

    if text == "thread_local" && next == Some("!") {
        out.push((tok.line, "forbidden `thread_local!` (GEN-031)".to_owned()));
        return;
    }

    if text == "extern" {
        if next == Some("crate") && matches!(next2, Some("std" | "alloc")) {
            out.push((
                tok.line,
                format!("forbidden `extern crate {}` (GEN-032)", next2.unwrap_or("")),
            ));
        } else if is_extern_block(toks, i) {
            out.push((tok.line, "forbidden `extern` block (GEN-032)".to_owned()));
        }
        return;
    }

    if matches!(text, "std" | "alloc") && next == Some("::") {
        out.push((tok.line, format!("forbidden `{text}::` path (GEN-032)")));
        return;
    }

    if INTERIOR_MUTABLE_TYPES.contains(&text) {
        out.push((
            tok.line,
            format!("forbidden interior-mutable type `{text}` (GEN-031)"),
        ));
    }
}

/// Whether `static` at `i` is part of a `'static` lifetime (the lexer already keeps `'static`
/// as one token, so this guards against any edge case where `'` precedes `static`).
fn is_lifetime_static(toks: &[Tok], i: usize) -> bool {
    i > 0 && toks[i - 1].text == "'"
}

/// Whether `extern` at `i` introduces an `extern { ... }` or `extern "..." { ... }` block.
/// String literals are stripped by `rs020::tokens`, so `extern "C" {` tokenizes as `extern`, `{`.
fn is_extern_block(toks: &[Tok], i: usize) -> bool {
    toks.get(i + 1).is_some_and(|t| t.text == "{")
}

/// Whether `toks[i..]` starts an outer attribute that is only active under `test` or `kani`:
/// `#[cfg(test)]`, `#[cfg(kani)]`, `#[cfg(all(..., test|kani, ...))]` (without any `not`), or
/// `#[cfg(any(test, kani))]` where every branch is `test` or `kani`.
fn is_test_or_kani_cfg(toks: &[Tok], i: usize) -> bool {
    if toks.get(i).map(|t| t.text.as_str()) != Some("#")
        || toks.get(i + 1).map(|t| t.text.as_str()) != Some("[")
        || toks.get(i + 2).map(|t| t.text.as_str()) != Some("cfg")
        || toks.get(i + 3).map(|t| t.text.as_str()) != Some("(")
    {
        return false;
    }
    let end = match_delim(toks, i + 1, "[", "]");
    // Strip the outer `)` of `cfg(...)` and `]` of `#[...]`.
    let inner = &toks[i + 4..end.saturating_sub(2)];
    if inner.iter().any(|t| t.text == "not") {
        return false;
    }
    match inner.first().map(|t| t.text.as_str()) {
        Some("test" | "kani" | "verus_keep_ghost") if inner.len() == 1 => true,
        Some("all") => inner
            .iter()
            .any(|t| matches!(t.text.as_str(), "test" | "kani" | "verus_keep_ghost")),
        Some("any") => {
            let args = inner.get(2..inner.len().saturating_sub(1)).unwrap_or(&[]);
            !args.is_empty()
                && args
                    .iter()
                    .filter(|t| t.text != ",")
                    .all(|t| matches!(t.text.as_str(), "test" | "kani" | "verus_keep_ghost"))
        }
        _ => false,
    }
}

/// Skips a `#[cfg(test)]` / `#[cfg(kani)]` attribute, any stacked attributes on the same item,
/// and the item itself (ending at `;` or a balanced `{ ... }`).
fn skip_cfg_item(toks: &[Tok], mut i: usize) -> usize {
    while i < toks.len() && toks[i].text == "#" && toks.get(i + 1).is_some_and(|t| t.text == "[") {
        i = match_delim(toks, i + 1, "[", "]");
    }
    while i < toks.len() {
        match toks[i].text.as_str() {
            ";" => return i + 1,
            "{" => return match_delim(toks, i, "{", "}"),
            "(" => i = match_delim(toks, i, "(", ")"),
            "[" => i = match_delim(toks, i, "[", "]"),
            _ => i += 1,
        }
    }
    i
}

/// Returns the index just past the closing delimiter matching `open` at `start`.
fn match_delim(toks: &[Tok], start: usize, open: &str, close: &str) -> usize {
    let mut depth = 0_usize;
    let mut i = start;
    while i < toks.len() {
        if toks[i].text == open {
            depth += 1;
        } else if toks[i].text == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::scan;

    #[test]
    fn clean_code_and_cfg_test_pass() {
        // req: GEN-031, GEN-032
        let src = r#"
            pub const TABLE: [u8; 2] = [1, 2];
            pub fn f(x: &'static [u8]) -> usize { x.len() }

            #[cfg(test)]
            mod tests {
                extern crate std;
                use std::sync::atomic::AtomicUsize;
                static mut BAD: usize = 0;
                thread_local! { static X: core::cell::Cell<u8> = core::cell::Cell::new(0); }
                extern "C" { fn foo(); }
            }

            #[cfg(kani)]
            mod proofs {
                use std::vec::Vec;
            }
        "#;
        assert_eq!(scan(src, false), Vec::new());
    }

    #[test]
    fn catches_static_mut_and_disallowed_static() {
        // req: GEN-031
        let src = "static mut G: u32 = 0;\nstatic H: u32 = 1;\n";
        let hits = scan(src, false);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].1.contains("static mut"));
        assert!(hits[1].1.contains("static"));
        // Even with allow_immutable_static, static mut is still forbidden.
        let hits_allowed = scan(src, true);
        assert_eq!(hits_allowed.len(), 1);
        assert!(hits_allowed[0].1.contains("static mut"));
    }

    #[test]
    fn catches_interior_mutability_and_thread_local() {
        // req: GEN-031
        let src =
            "use core::cell::RefCell;\nuse core::sync::atomic::AtomicU32;\nthread_local! {}\n";
        let hits = scan(src, false);
        assert_eq!(hits.len(), 3);
    }

    #[test]
    fn catches_extern_and_std_alloc_paths() {
        // req: GEN-032
        let src = r#"
            extern crate std;
            extern crate alloc;
            extern "C" { fn clock(); }
            fn g() { let _ = std::time::Instant::now(); let _ = alloc::vec::Vec::<u8>::new(); }
        "#;
        let hits = scan(src, false);
        assert_eq!(hits.len(), 5);
    }

    #[test]
    fn scans_compound_cfg_with_not_or_prod_any() {
        // req: GEN-031, GEN-032
        let src = r#"
            #[cfg(all(not(test), feature = "foo"))]
            static BAD1: u32 = 1;

            #[cfg(any(test, feature = "foo"))]
            static BAD2: u32 = 2;

            #[cfg(any(test, kani))]
            static OK_TEST_ONLY: u32 = 3;
        "#;
        let hits = scan(src, false);
        assert_eq!(hits.len(), 2);
    }
}
