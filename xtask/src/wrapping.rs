//! `xtask wrapping`: mechanical check requiring a reason comment on every `wrapping_*`
//! operation in library code (GEN-020; #317).
//!
//! **The rule.** Every call to a `wrapping_*` arithmetic operation in the library code of the
//! crates of [`crate::loops::crates`] (Layers 0–2, the facade, and `aldis-ffi`, excluding
//! `cfg(test)`, `cfg(kani)`, and `cfg(verus_keep_ghost)` modules and items) must be covered by a
//! comment block directly above the statement or expression containing it:
//!
//! ```text
//! // wrap: cannot overflow, <bound and why>
//! // wrap: modular, <the modulus and the clause>
//! ```
//!
//! The block starts with `// wrap:` followed by `cannot overflow, <reason>` or
//! `modular, <reason>` (with a non-empty reason) and may continue on `//` lines. One `// wrap:`
//! block covers all `wrapping_*` calls in the statement or expression starting on the line
//! directly below the block, up to the first `;`, `,`, or `{` at delimiter depth 0, the closing
//! delimiter of an enclosing group, a blank line, or another `// wrap:` block.
//!
//! `xtask wrapping` fails on a `wrapping_*` call with no covering `// wrap:` comment, on a
//! comment that does not start with `cannot overflow, <reason>` or `modular, <reason>`, and on a
//! `// wrap:` comment that covers no `wrapping_*` call.

use std::fmt::Write as _;

use crate::loops::{after_group, after_item, crates, modules, test_only};
use crate::repo;
use crate::rs020::{Tok, tokens};

/// The marker of a wrapping-arithmetic reason comment.
pub const MARKER: &str = "// wrap:";

/// The two allowed classifications after [`MARKER`].
const KINDS: [&str; 2] = ["cannot overflow,", "modular,"];

/// One `wrapping_*` call found in library code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappingCall {
    /// The file, relative to the crate's `src/`.
    pub file: String,
    /// The operation name (e.g. `wrapping_add`).
    pub op: String,
    /// 1-based line number of the operation token.
    pub line: usize,
    /// Index of the operation token in `tokens(src)`.
    tok_index: usize,
}

/// One `// wrap:` annotation block in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Annotation {
    /// 1-based line number of the `// wrap:` marker.
    at: usize,
    /// 1-based line number directly below the comment block.
    below: usize,
    /// Full text after `// wrap:`, trimmed.
    text: String,
}

/// Whether token `i` is a call to a `wrapping_*` operation (method call `.wrapping_*(` or
/// associated call `::wrapping_*(` / `wrapping_*::<…>(`).
fn is_wrapping_call(t: &[Tok], i: usize) -> bool {
    let tok = &t[i];
    if !tok.text.starts_with("wrapping_") {
        return false;
    }
    let preceded_by_call_sep = i > 0 && matches!(t[i - 1].text.as_str(), "." | "::");
    let followed_by_call = t
        .get(i + 1)
        .is_some_and(|next| matches!(next.text.as_str(), "(" | "::"));
    preceded_by_call_sep && followed_by_call
}

/// Scans one library source file for `wrapping_*` calls, skipping `cfg(test)`, `cfg(kani)`, and
/// `cfg(verus_keep_ghost)` items.
fn scan(file: &str, src: &str) -> (Vec<Tok>, Vec<WrappingCall>) {
    let t = tokens(src);
    let mut out = Vec::new();
    let mut i = 0;
    let mut skip_next = false;
    while i < t.len() {
        if t[i].text == "#" && t.get(i + 1).is_some_and(|tok| tok.text == "[") {
            let end = after_group(&t, i + 1);
            skip_next |= test_only(t.get(i + 2..end.saturating_sub(1)).unwrap_or(&[]));
            i = end;
            continue;
        }
        if skip_next {
            i = after_item(&t, i);
            skip_next = false;
            continue;
        }
        if is_wrapping_call(&t, i) {
            out.push(WrappingCall {
                file: file.to_owned(),
                op: t[i].text.clone(),
                line: t[i].line,
                tok_index: i,
            });
        }
        i += 1;
    }
    (t, out)
}

/// Extracts all `// wrap:` annotation blocks from `src`.
fn annotations(src: &str) -> Vec<Annotation> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut n = 0;
    while n < lines.len() {
        let line = lines.get(n).map_or("", |l| l.trim_start());
        if let Some(reason) = line.strip_prefix(MARKER) {
            let mut text = reason.trim().to_owned();
            let mut end = n + 1;
            while let Some(next) = lines.get(end).map(|l| l.trim_start()) {
                let Some(more) = next
                    .strip_prefix("//")
                    .filter(|m| !m.starts_with(['/', '!']) && !m.trim_start().starts_with("wrap:"))
                else {
                    break;
                };
                if !more.trim().is_empty() {
                    if !text.is_empty() {
                        text.push(' ');
                    }
                    text.push_str(more.trim());
                }
                end += 1;
            }
            out.push(Annotation {
                at: n + 1,
                below: end + 1,
                text: text.trim().to_owned(),
            });
            n = end;
        } else {
            n += 1;
        }
    }
    out
}

/// Validates the reason text of a `// wrap:` annotation: must start with `cannot overflow,` or
/// `modular,` followed by a non-empty reason.
fn valid_reason(text: &str) -> bool {
    KINDS.iter().any(|prefix| {
        text.strip_prefix(prefix)
            .is_some_and(|rest| !rest.trim().is_empty())
    })
}

/// Token index range `[start, end)` of the statement or expression beginning on line `below`
/// (stopped at `;`, `,`, or `{` at depth 0, a closing delimiter below depth 0, a blank line, or
/// another `// wrap:` annotation).
fn covered_token_range(
    t: &[Tok],
    lines: &[&str],
    below: usize,
    next_marker: Option<usize>,
) -> Option<(usize, usize)> {
    let start = t.iter().position(|tok| tok.line >= below)?;
    // The target statement must begin on `below` itself (not after a blank line or another comment).
    if t[start].line != below {
        return None;
    }
    let mut depth: i32 = 0;
    let mut i = start;
    let mut prev_line = below;
    while i < t.len() {
        let tok_line = t[i].line;
        if let Some(m) = next_marker
            && tok_line >= m
        {
            break;
        }
        // A blank line between tokens ends the covered expression.
        if tok_line > prev_line + 1
            && (prev_line..tok_line.saturating_sub(1))
                .any(|ln| lines.get(ln).is_some_and(|l| l.trim().is_empty()))
        {
            break;
        }
        prev_line = tok_line;
        match t[i].text.as_str() {
            "(" | "[" => depth += 1,
            "{" => {
                if depth == 0 {
                    break;
                }
                depth += 1;
            }
            ")" | "]" | "}" => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            ";" | "," if depth == 0 => {
                // Include this token's line as the end of the statement/item, then stop.
                i += 1;
                break;
            }
            _ => {}
        }
        i += 1;
    }
    Some((start, i))
}

/// All `wrapping_*` calls of a crate's library code.
pub fn crate_calls(krate: &str) -> Result<Vec<WrappingCall>, String> {
    let src = repo::root().join("crates").join(krate).join("src");
    Ok(modules(&src)?
        .iter()
        .flat_map(|(rel, text)| scan(rel, text).1)
        .collect())
}

/// Problems in one file: unannotated `wrapping_*` calls, malformed `// wrap:` reasons, and
/// `// wrap:` comments that cover no `wrapping_*` call.
pub fn problems(prefix: &str, file: &str, src: &str) -> Vec<String> {
    let (toks, calls) = scan(file, src);
    let notes = annotations(src);
    let lines: Vec<&str> = src.lines().collect();
    let full_path = format!("{prefix}{file}");

    let ranges: Vec<Option<(usize, usize)>> = notes
        .iter()
        .enumerate()
        .map(|(idx, note)| {
            let next_marker = notes.get(idx + 1).map(|n| n.at);
            covered_token_range(&toks, &lines, note.below, next_marker)
        })
        .collect();

    let mut out = Vec::new();
    for call in &calls {
        let covered = ranges
            .iter()
            .any(|r| r.is_some_and(|(start, end)| call.tok_index >= start && call.tok_index < end));
        if !covered {
            out.push(format!(
                "{full_path}:{}: `{}` has no `{MARKER} cannot overflow, <reason>` or `{MARKER} modular, <reason>` comment above it",
                call.line, call.op
            ));
        }
    }
    for (note, range) in notes.iter().zip(ranges.iter()) {
        if !valid_reason(&note.text) {
            out.push(format!(
                "{full_path}:{}: `{MARKER}` must start with `cannot overflow, <reason>` or `modular, <reason>`",
                note.at
            ));
        }
        let covers_any = range.is_some_and(|(start, end)| {
            calls
                .iter()
                .any(|c| c.tok_index >= start && c.tok_index < end)
        });
        if !covers_any {
            out.push(format!(
                "{full_path}:{}: `{MARKER}` does not cover any `wrapping_*` call",
                note.at
            ));
        }
    }
    out
}

/// Problems of a crate's library code.
fn crate_problems(krate: &str) -> Result<Vec<String>, String> {
    let src = repo::root().join("crates").join(krate).join("src");
    Ok(modules(&src)?
        .iter()
        .flat_map(|(rel, text)| problems(&format!("crates/{krate}/src/"), rel, text))
        .collect())
}

/// `xtask wrapping [list [<crate>...]]`: checks that every `wrapping_*` call in library code
/// carries a `// wrap: cannot overflow, …` or `// wrap: modular, …` comment (#317).
pub fn run(args: &[&str]) -> Result<usize, String> {
    let (list, names) = match args {
        ["list", rest @ ..] => (true, rest),
        rest => (false, rest),
    };
    let crates: Vec<&str> = if names.is_empty() {
        crates()
    } else {
        names.to_vec()
    };
    let mut total = 0;
    let mut out = String::new();
    let mut failures = Vec::new();
    for krate in &crates {
        let calls = crate_calls(krate)?;
        total += calls.len();
        failures.extend(crate_problems(krate)?);
        for c in &calls {
            writeln!(out, "crates/{krate}/src/{}:{}\t{}", c.file, c.line, c.op)
                .expect("write to String");
        }
    }
    if list {
        print!("{out}");
    }
    if !failures.is_empty() {
        for f in &failures {
            eprintln!("wrapping: {f}");
        }
        return Err(format!(
            "{} wrapping-arithmetic comment problem(s) (#317)",
            failures.len()
        ));
    }
    println!(
        "wrapping: {} crate(s), {total} wrapping_* call(s) in library code, all annotated",
        crates.len()
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_single_and_multiline_annotated_calls() {
        let src = r"
            fn f(a: u8, b: u8) -> u16 {
                // wrap: modular, 2^8 sequence space (232.1 §5.2.4)
                let x = a.wrapping_add(b);
                // wrap: cannot overflow, a <= 9 and b <= 9 so result <= 99
                let y = u16::from(x)
                    .wrapping_mul(10)
                    .wrapping_add(u16::from(b));
                y
            }
        ";
        assert_eq!(problems("src/", "a.rs", src), Vec::<String>::new());
    }

    #[test]
    fn rejects_unannotated_and_bad_prefix_and_dangling() {
        let src = r"
            fn f(a: u8) -> u8 {
                let x = a.wrapping_add(1);
                // wrap: just because
                let y = x.wrapping_sub(1);
                // wrap: cannot overflow,
                let z = y.wrapping_add(1);
                // wrap: cannot overflow, nothing here
                let w = z;
                w
            }
        ";
        let p = problems("src/", "a.rs", src);
        assert_eq!(p.len(), 4, "{p:?}");
        assert!(p[0].contains("wrapping_add"));
        assert!(p[1].contains("must start with"));
        assert!(p[2].contains("must start with"));
        assert!(p[3].contains("does not cover"));
    }

    #[test]
    fn does_not_leak_across_struct_fields_or_if_body() {
        let src = r"
            struct S { a: u8, b: u8 }
            fn f(x: u8) -> S {
                // wrap: cannot overflow, x < 10
                if x.wrapping_add(1) < 11 {
                    let _ = x.wrapping_sub(1);
                }
                S {
                    // wrap: modular, mod 256
                    a: x.wrapping_add(1),
                    b: x.wrapping_add(2),
                }
            }
        ";
        let p = problems("src/", "a.rs", src);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[0].contains("wrapping_sub"));
        assert!(p[1].contains("wrapping_add"));
    }

    #[test]
    fn skips_test_kani_and_verus_ghost_items_and_ignores_variables() {
        let src = r"
            fn ok(wrapping_count: u8) -> u8 {
                wrapping_count
            }
            #[cfg(test)]
            mod tests {
                fn t(x: u8) -> u8 { x.wrapping_add(1) }
            }
            #[cfg(kani)]
            fn k(x: u8) -> u8 { x.wrapping_add(1) }
            #[cfg(verus_keep_ghost)]
            fn v(x: u8) -> u8 { x.wrapping_add(1) }
        ";
        assert_eq!(problems("src/", "a.rs", src), Vec::<String>::new());
    }
}
