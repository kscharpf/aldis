//! `cargo xtask verus`: runs the standalone Verus deductive proofs and prints each one's result
//! and wall-clock time (`docs/verification/formal-verification.md` §10, OI-42 option (b)).
//!
//! The gating check `verus` of `cargo xtask verify` runs this command in the verification image.
//! Verus is pinned to [`VERUS_VERSION`]; another version is refused, since the trusted base of a
//! proof includes the tool (`docs/verification/formal-verification.md` §5).

use std::process::Command;
use std::time::Instant;

use crate::repo;

/// The pinned Verus release; `xtask/verify/Containerfile` installs the same.
pub const VERUS_VERSION: &str = "0.2026.11.22.1ce6a59";

/// Verified production Rust modules, relative to the repository root.
const PROOFS: &[&str] = &[
    "crates/ccsds-cop1/src/fop1/kernel.rs",
    "crates/ccsds-time/src/cuc_kernel.rs",
    "crates/ccsds-spp/src/kernel.rs",
    "crates/ccsds-core/src/kernel.rs",
    "crates/ccsds-sdls/src/kernel.rs",
    "crates/ccsds-sync/src/tc_kernel.rs",
    "crates/ccsds-sync/src/tm_coding_kernel.rs",
];

/// Extracts the release string from `verus --version` output (`Version: <ver>`).
fn parse_version(stdout: &str) -> Option<String> {
    for line in stdout.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("Version:") {
            let ver = rest.trim();
            if !ver.is_empty() {
                return Some(ver.to_owned());
            }
        }
    }
    None
}

/// Parses `verification results:: <verified> verified, <errors> errors`.
fn parse_results(output: &str) -> Option<(usize, usize)> {
    for line in output.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix("verification results::") else {
            continue;
        };
        let mut parts = rest.split(',');
        let verified = parts
            .next()?
            .split_whitespace()
            .next()?
            .parse::<usize>()
            .ok()?;
        let errors = parts
            .next()?
            .split_whitespace()
            .next()?
            .parse::<usize>()
            .ok()?;
        return Some((verified, errors));
    }
    None
}

/// The version `verus --version` reports.
fn verus_version() -> Result<String, String> {
    let out = Command::new("verus")
        .arg("--version")
        .output()
        .map_err(|e| {
            format!(
                "verus not found ({e}); install release {VERUS_VERSION} from \
                 https://github.com/verus-lang/verus/releases/tag/release/{VERUS_VERSION}"
            )
        })?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_version(&text)
        .filter(|_| out.status.success())
        .ok_or_else(|| {
            format!(
                "could not read Verus version from `verus --version`; install release \
                 {VERUS_VERSION}"
            )
        })
}

/// Runs every proof in [`PROOFS`]; the problems are the proofs that failed or reported errors.
pub fn run() -> Result<usize, String> {
    let version = verus_version()?;
    if version != VERUS_VERSION {
        return Err(format!(
            "Verus {version} found, {VERUS_VERSION} pinned; install release {VERUS_VERSION}"
        ));
    }
    let root = repo::root();
    let mut problems = 0;
    for proof in PROOFS {
        let start = Instant::now();
        let out = Command::new("verus")
            .args(["--edition=2024", "--crate-type=lib", proof])
            .current_dir(&root)
            .output()
            .map_err(|e| format!("verus {proof}: {e}"))?;
        let wall = start.elapsed().as_secs_f64();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        match parse_results(&stdout) {
            Some((verified, 0)) if out.status.success() && verified > 0 => {
                println!("verus: {proof}: {verified} verified, 0 errors ({wall:.1} s)");
            }
            Some((verified, errors)) => {
                eprintln!(
                    "verus: {proof}: FAILED ({verified} verified, {errors} errors, {wall:.1} s)"
                );
                if !stdout.is_empty() {
                    eprintln!("{stdout}");
                }
                if !stderr.is_empty() {
                    eprintln!("{stderr}");
                }
                problems += 1;
            }
            None => {
                eprintln!("verus: {proof}: FAILED (no verification results line, {wall:.1} s)");
                if !stdout.is_empty() {
                    eprintln!("{stdout}");
                }
                if !stderr.is_empty() {
                    eprintln!("{stderr}");
                }
                problems += 1;
            }
        }
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: VER-056
    #[test]
    fn the_image_installs_the_pinned_verus() {
        let containerfile =
            crate::repo::read(&crate::repo::root().join("xtask/verify/Containerfile")).unwrap();
        assert!(
            containerfile.contains(&format!("verus-{VERUS_VERSION}-$varch-linux.zip")),
            "Containerfile must install verus-{VERUS_VERSION}-$varch-linux.zip"
        );
        assert!(
            containerfile.contains("verus --version | grep -q"),
            "Containerfile must assert the pinned Verus version"
        );
    }

    // req: VER-056
    #[test]
    fn parse_version_extracts_release() {
        let sample = "\
Verus
  Version: 0.2026.11.22.1ce6a59
  Profile: release
  Platform: linux_x86_64
  Toolchain: 1.100.0-x86_64-unknown-linux-gnu
";
        assert_eq!(
            parse_version(sample).as_deref(),
            Some("0.2026.11.22.1ce6a59")
        );
        assert_eq!(parse_version("no version here"), None);
    }

    // req: VER-056
    #[test]
    fn parse_results_extracts_counts() {
        assert_eq!(
            parse_results("verification results:: 48 verified, 0 errors\n"),
            Some((48, 0))
        );
        assert_eq!(
            parse_results("verification results:: 47 verified, 1 errors\n"),
            Some((47, 1))
        );
        assert_eq!(parse_results("something else"), None);
    }
}
