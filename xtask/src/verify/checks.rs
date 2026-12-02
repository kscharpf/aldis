//! The checks of the verification run (VER-056): one per job of the former pull-request
//! workflows, with the same names (`.github/workflows/ci.yml`, `cpp.yml`), so that
//! `docs/verification/analysis-records.md` can name them.
//!
//! Each check is a Bash script run with `-euo pipefail` from the root of the checkout, with
//! `RUNNER_TEMP` set to an empty directory of its own.

/// The reason recorded for a nightly-only check ([`Check::nightly`]) in a run without `--all`.
pub const NIGHTLY_ONLY: &str = "nightly only (VER-059)";

/// Bare-metal Rust targets of the matrix (docs/06-verification.md §4).
const RUST_BARE_METAL: &[&str] = &[
    "thumbv7em-none-eabihf",
    "armv7r-none-eabihf",
    "riscv32imac-unknown-none-elf",
    "riscv64gc-unknown-none-elf",
];

/// Where a check can run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    /// In the verification image, on any supported host: a portable check.
    Container,
    /// In the verification image, only on an `x86_64` host (the tool exists only for it).
    ContainerX64,
    /// On the host itself, only when it is macOS.
    MacOs,
}

impl Host {
    /// The name recorded in the evidence record.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::ContainerX64 => "container-x86_64",
            Self::MacOs => "macos",
        }
    }
}

/// The part of a hosted verification run that runs a check (VER-067): the checks of one group
/// share build artefacts, so they run in one job, and the jobs of a run run side by side. A
/// group is a tool for the hosted run only; a local run runs every check in one container.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    /// The host build of the workspace: format, lints, tests, the feature combinations, the C
    /// header, and the bare-metal builds of the library.
    Host,
    /// The big-endian run, the RISC-V exerciser, and the layering and dependency checks.
    Cross,
    /// The instrumented build, the checks that read the whole tree, the reference application,
    /// and the fuzz smoke run.
    Coverage,
    /// The tooling nightly with `core` built from source: stack depth, the LEON3 build, and the
    /// Cortex-M and Cortex-R exercisers.
    Embedded,
}

impl Group {
    /// Every group, in the order of the record's `host.parts`.
    pub const ALL: [Self; 4] = [Self::Host, Self::Cross, Self::Coverage, Self::Embedded];

    /// The name used on the command line and in the evidence record.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Cross => "cross",
            Self::Coverage => "coverage",
            Self::Embedded => "embedded",
        }
    }

    /// The group named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|g| g.name() == name)
    }
}

/// A named list of path patterns: `*` matches within one path segment, `**` any number of
/// segments (`scope::matches`).
#[derive(Debug, PartialEq, Eq)]
pub struct PathList {
    /// Shown by `cargo xtask verify list`.
    pub name: &'static str,
    /// The patterns, relative to the repository root.
    pub patterns: &'static [&'static str],
}

// The inputs of the checks (VER-056): every path a check builds, reads, or is run by. A check
// runs when a changed path matches one of its inputs, and a changed path that matches no check's
// inputs and is in none of the lists of `SPEC_ONLY` runs every check. Precision never at the cost of soundness: when a
// check starts reading a new path, add the path here in the same change; when unsure, include it.
//
// The differential tests of track C (`difftest/`, VER-053, milestone C1) will read both the Rust
// crates and `cpp/`: their checks take `Inputs::Paths(&[&RUN, &RUST, &CPP, &DIFFTEST])`, with a
// `DIFFTEST` list naming `difftest/**` and whatever else they read.

/// Read by every check: the verification run itself. `xtask/` holds the harness that runs and
/// judges every check, the image definition (`xtask/verify/`), and every `cargo xtask` command;
/// building xtask reads the workspace manifests, `.cargo/`, and `aldis-testkit`; the image is
/// built from the files of `image::INPUTS`.
pub const RUN: PathList = PathList {
    name: "run",
    patterns: &[
        "xtask/**",
        "Cargo.toml",
        "Cargo.lock",
        ".cargo/**",
        "crates/*/Cargo.toml",
        "crates/aldis-testkit/**",
        "rust-toolchain.toml",
        "tooling-nightly",
        "toolchains.lock",
        ".github/actions/setup-cpp/setup_cpp.py",
    ],
};

/// Read by every Rust check: the crates and the separate workspaces (`exerciser/`, `fuzz/`,
/// `refapp/`, `crosscheck/`), their lint, format, licence, and coverage settings, the vectors that
/// their tests and the exerciser load, and the SANA snapshots a test compares with the generated
/// tables (`aldis-uslp/tests/restricted.rs`), and the committed header, which a test of `aldis-ffi`
/// compares with its mirror enums (`src/mirror.rs`). One list for all of them: a finer split would save
/// little and risk missing a path. The workflows, which no check reads, are in `GITHUB`.
pub const RUST: PathList = PathList {
    name: "rust",
    patterns: &[
        "crates/**",
        "exerciser/**",
        "fuzz/**",
        "refapp/**",
        "crosscheck/**",
        "test-vectors/**",
        "specs/sana/**",
        "include/aldis/aldis.h",
        "clippy.toml",
        "rustfmt.toml",
        ".rustfmt.toml",
        "deny.toml",
        "coverage-waivers.toml",
        "LICENSE-MIT",
        "LICENSE-APACHE",
    ],
};

/// Historical C++ test input list, empty with Track C retired.
pub const XTASK_TESTS: PathList = PathList {
    name: "xtask-tests",
    patterns: &[],
};

/// Read by the former C++ checks; empty with Track C retired.
pub const CPP: PathList = PathList {
    name: "cpp",
    patterns: &[],
};

/// Read by the `header` check (CABI-001…003): the C ABI crate `aldis-ffi`, every crate that its
/// `aldis` dependency builds with `full`, which the check compiles into the static library,
/// and the committed header `include/` with its C++ wrapper `aldis.hpp`. One pattern
/// for the crates: `full` enables all of them, and a narrower list would miss a crate when the
/// facade gains it. The engine-scenario vectors that the C++ tests of `aldis.hpp` run (CABI-072):
/// `test-vectors/cop1/` and `test-vectors/link/`.
pub const FFI: PathList = PathList {
    name: "ffi",
    patterns: &[
        "crates/**",
        "include/**",
        "test-vectors/cop1/**",
        "test-vectors/link/**",
    ],
};

/// Read by the check `c-sanitizers` (VER-026): the C ABI crate and what it builds, the header
/// the C harness includes, and the vectors the harness reads.
pub const C_SANITIZERS_LIST: PathList = PathList {
    name: "c-sanitizers",
    patterns: &["crates/**", "include/**", "test-vectors/**"],
};

/// Read by the check `ffi-miri` (VER-026, GEN-071): the crates the `aldis-ffi` tests build, the
/// vectors its tests read, and the committed header, which a unit test of `aldis-ffi` embeds with
/// `include_str!` (`crates/aldis-ffi/src/mirror.rs`) and compares with the mirror enums.
pub const FFI_MIRI_LIST: PathList = PathList {
    name: "ffi-miri",
    patterns: &["crates/**", "include/**", "test-vectors/**"],
};

/// Read by the non-gating check `kani` (OI-42): the crates with Kani proof harnesses, whose
/// `proofs.rs` and the code it calls are what the check proves. Their manifests, the workspace,
/// and `xtask` (which runs the harnesses) are in `RUN`.
pub const KANI: PathList = PathList {
    name: "kani",
    patterns: &[
        "crates/aldis-core/**",
        "crates/aldis-spp/**",
        "crates/aldis-time/**",
        "crates/aldis-tc/**",
        "crates/aldis-cop1/**",
    ],
};

/// Read by the gating check `verus` (OI-42 option (b)): production Rust modules verified directly
/// by Verus (`cargo xtask verus`). `xtask` and `rust-toolchain.toml` are in `RUN`.
pub const VERUS: PathList = PathList {
    name: "verus",
    patterns: &["crates/aldis-cop1/src/fop1/kernel.rs"],
};

/// Read by the check `stack` (VER-011, GEN-022): the library crates and `aldis-ffi`, whose
/// static library it builds for each bare-metal target; the exerciser, which it also builds, and
/// the vectors that the exerciser's build script embeds. Its budgets and exemptions
/// (`xtask/stack-budgets.toml`), its module, and the tooling nightly that builds it are in `RUN`.
pub const STACK: PathList = PathList {
    name: "stack",
    patterns: &["crates/**", "exerciser/**", "test-vectors/**"],
};

/// Documentation: read by `spec` only (spec lint, links, vectors, field catalogue, traces), so a
/// change to these paths alone runs only `spec`; a change to the field
/// catalogue or the error catalogue in `docs/03-api-model.md` alone fails `spec` until
/// `cargo xtask fields --write` or `cargo xtask status --write` regenerates its files, which are
/// Rust and C++ inputs. Not documentation: the crate READMEs,
/// which are doctests, `test-vectors/README.md`, which lies under the Rust and C++ input
/// `test-vectors/`, and every other `.md` file outside these paths, such as `cpp/README.md`
/// (installed by the C++ build) and `refapp/golden/CHANGES.md`.
pub const DOCS: PathList = PathList {
    name: "docs",
    patterns: &["docs/**", "*.md", "specs/README.md", "specs/manifest.tsv"],
};

/// The GitHub configuration that no check reads but `spec` (which reads every path: spec lint
/// scans the workflows for requirement IDs, `consistency` reads `nightly.yml`, and `links` the
/// pull-request template), so that a change to these paths alone runs only `spec`, as
/// documentation does (except the workflows, `.github/zizmor.yml`, and the `action.yml` files,
/// which `shell` also reads: `WORKFLOWS`): the workflows, the definitions of the composite actions, the pull-request
/// template, the code owners, and the Dependabot configuration. A check takes its tools from the
/// image and gives the same result on a contributor's machine, which never reads these files, as
/// in `verify.yml` (VER-060); the nightly runs, which use the workflows, run every check
/// (VER-059). Not here: `.github/actions/setup-cpp/setup_cpp.py`, which the image runs (`RUN`),
/// and any other file of `.github/`, which is in no list and so runs every check.
pub const GITHUB: PathList = PathList {
    name: "github",
    patterns: &[
        ".github/workflows/**",
        ".github/zizmor.yml",
        ".github/actions/setup-rust/**",
        ".github/actions/get-xtask/**",
        ".github/actions/setup-cpp/action.yml",
        ".github/pull_request_template.md",
        ".github/CODEOWNERS",
        ".github/dependabot.yml",
    ],
};

/// The root configuration that no check reads but `spec` (which reads every path), so that a
/// change to these paths alone runs only `spec`, as documentation does: `.gitignore`, which says
/// only which files git leaves untracked. Every check runs in a fresh checkout of the commit,
/// which has no untracked files, and none lists untracked files (`git ls-files` without
/// `--others`; the directories that xtask skips are its own list, `repo::SKIP`). Not here:
/// `.gitattributes`, whose attributes can change the bytes a checkout writes (`text`, `eol`,
/// `filter`), and every other root file, which is in no list and so runs every check.
pub const ROOT_CONFIG: PathList = PathList {
    name: "root-config",
    patterns: &[".gitignore"],
};

/// The README, which the `refapp` check reads besides `RUST`: its sequence diagram must be the one
/// decoded from the golden trace and its demo output the one of a fresh run (APP-153, APP-154). Also in `DOCS`, so a change to it runs `spec` too.
pub const README_DIAGRAM: PathList = PathList {
    name: "readme-diagram",
    patterns: &["README.md"],
};

/// The shell scripts that a coordinator or an agent runs on a contributor's machine: `scripts/`
/// (`reverify`, `pr-status`, `cleanup-merged`, their tests, ...), the hooks of `.claude/hooks/`,
/// and `specs/fetch.sh`. Only `shell` reads them (VER-071): it lints, measures, and tests them;
/// the other checks run `cargo xtask` and the commands of their own scripts, and the image does
/// not contain them. `spec` reads every path, so a script that names a requirement or a link is
/// still checked. `xtask/verify/entrypoint.sh` is in `RUN`. A tracked shell file anywhere else
/// would not be in `SCRIPTS` (under `crates/` it is in the lists of other checks, under
/// `.github/` in `WORKFLOWS` or the lists of `spec` only), so `scripts/check-shell` fails on it
/// until its path is added here.
pub const SCRIPTS: PathList = PathList {
    name: "scripts",
    patterns: &["scripts/**", ".claude/hooks/**", "specs/fetch.sh"],
};

/// The GitHub Actions workflows, the configuration of the linter that reads them, and the
/// definitions of the composite actions that `actionlint` checks their `with:` inputs against:
/// `shell` runs `actionlint` and `zizmor` on them (VER-071). Also in `GITHUB`, so a change to
/// them runs `spec` too.
pub const WORKFLOWS: PathList = PathList {
    name: "workflows",
    patterns: &[
        ".github/workflows/**",
        ".github/zizmor.yml",
        ".github/actions/*/action.yml",
    ],
};

/// The lists that `spec` alone reads (VER-056): documentation, the GitHub configuration, and the
/// root configuration.
pub const SPEC_ONLY: [&PathList; 3] = [&DOCS, &GITHUB, &ROOT_CONFIG];

/// What a check reads (VER-056).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inputs {
    /// Every path of the repository: the check runs on every change.
    Everything,
    /// The paths that match a pattern of one of these lists.
    Paths(&'static [&'static PathList]),
}

impl Inputs {
    /// Whether `path` is one of them.
    pub fn contains(self, path: &str) -> bool {
        match self {
            Self::Everything => true,
            Self::Paths(lists) => lists.iter().any(|l| l.contains(path)),
        }
    }

    /// Every pattern, as the record lists them.
    pub fn patterns(self) -> Vec<&'static str> {
        match self {
            Self::Everything => vec!["**"],
            Self::Paths(lists) => lists
                .iter()
                .flat_map(|l| l.patterns.iter().copied())
                .collect(),
        }
    }

    /// The names of the lists, for `cargo xtask verify list`.
    pub fn label(self) -> String {
        match self {
            Self::Everything => "every path".to_owned(),
            Self::Paths(lists) => lists.iter().map(|l| l.name).collect::<Vec<_>>().join("+"),
        }
    }
}

impl PathList {
    /// Whether `path` matches one of the patterns.
    pub fn contains(&self, path: &str) -> bool {
        self.patterns.iter().any(|p| super::scope::matches(p, path))
    }
}

const RUST_INPUTS: Inputs = Inputs::Paths(&[&RUN, &RUST]);
const RUST_TEST_INPUTS: Inputs = Inputs::Paths(&[&RUN, &RUST, &XTASK_TESTS]);
const CPP_INPUTS: Inputs = Inputs::Paths(&[&RUN, &CPP]);
const FFI_INPUTS: Inputs = Inputs::Paths(&[&RUN, &FFI]);
const KANI_INPUTS: Inputs = Inputs::Paths(&[&RUN, &KANI]);
const VERUS_INPUTS: Inputs = Inputs::Paths(&[&RUN, &VERUS]);
const SANITIZER_INPUTS: Inputs = Inputs::Paths(&[&RUN, &C_SANITIZERS_LIST]);
const MIRI_INPUTS: Inputs = Inputs::Paths(&[&RUN, &FFI_MIRI_LIST]);
const STACK_INPUTS: Inputs = Inputs::Paths(&[&RUN, &STACK]);
const REFAPP_INPUTS: Inputs = Inputs::Paths(&[&RUN, &RUST, &README_DIAGRAM]);
const SHELL_INPUTS: Inputs = Inputs::Paths(&[&RUN, &SCRIPTS, &WORKFLOWS]);

/// One check of the verification run.
#[derive(Clone, Debug)]
pub struct Check {
    /// Stable name, as the former CI job (`clippy`, `exerciser-thumbv7em-none-eabihf`, ...).
    pub name: String,
    /// Where it runs.
    pub host: Host,
    /// A C++ check: `--all-cpp` runs it even when none of its inputs changed.
    pub cpp: bool,
    /// What it reads: it is skipped when none of these changed (VER-056).
    pub inputs: Inputs,
    /// A failure fails the run. Only the LEON3 checks, Rust and C++ (OI-08), and the Kani proofs
    /// (OI-42) are reported without gating.
    pub gating: bool,
    /// A nightly-only check: it runs only in a run with `--all`, which is what the nightly
    /// verification run uses (VER-059), and every other run records it as not run with
    /// [`NIGHTLY_ONLY`]. It is never skipped, reused, or a source (VER-056). Only `kani` (OI-42,
    /// maintainer decision 2026-10-24) and `ffi-miri-lib` (2026-11-07).
    pub nightly: bool,
    /// Its typical duration in seconds, which orders the run only ([`run_order`]) and balances
    /// the groups (VER-067): the mean of its durations in three full GitHub-hosted runs of VER-060
    /// (`x86_64`, an empty build cache, the groups side by side; 2026-10-29), rounded; for
    /// `test-macos`, which runs on macOS only, the median of the local runs. A value that has
    /// gone stale changes the order in which the checks run, never a result.
    pub secs: u16,
    /// The part of a hosted run that runs it (VER-067); `None` for a check that no hosted run
    /// makes: `test-macos` needs a macOS host, and `kani` runs only at night (VER-059).
    pub group: Option<Group>,
    /// The Bash script.
    pub script: String,
}

fn check(
    name: impl Into<String>,
    host: Host,
    cpp: bool,
    secs: u16,
    script: impl Into<String>,
) -> Check {
    Check {
        name: name.into(),
        host,
        cpp,
        inputs: if cpp { CPP_INPUTS } else { RUST_INPUTS },
        gating: true,
        nightly: false,
        secs,
        group: None,
        script: script.into(),
    }
}

/// `check` in `group`.
fn grouped(group: Group, check: Check) -> Check {
    Check {
        group: Some(group),
        ..check
    }
}

/// `check` with other inputs than its kind's.
fn reading(inputs: Inputs, check: Check) -> Check {
    Check { inputs, ..check }
}

/// Every check, in table order: the order of the record and of `verify list`.
pub fn all() -> Vec<Check> {
    let mut out = rust();
    out.extend(cpp());
    out
}

/// Every check, in the order a run executes them: the gating checks first, the quickest first
/// (by [`Check::secs`], ties in table order), then the non-gating ones the same way. A run that
/// stops at its first gating failure (`--fail-fast`, the default with `--publish`) then stops
/// as early as it can, and a non-gating check, which never stops a run, never delays a stop.
/// No check depends on another having run before it: each builds what it needs.
pub fn run_order() -> Vec<Check> {
    let mut out = all();
    out.sort_by_key(|c| (!c.gating, c.secs));
    out
}

fn rust() -> Vec<Check> {
    let c = Host::Container;
    let mut out = vec![
        grouped(Group::Host, check("fmt", c, false, 4, FMT)),
        grouped(Group::Host, check("clippy", c, false, 38, CLIPPY)),
        grouped(
            Group::Host,
            reading(RUST_TEST_INPUTS, check("test", c, false, 48, TEST)),
        ),
        reading(
            RUST_TEST_INPUTS,
            check("test-macos", Host::MacOs, false, 23, TEST),
        ),
        // Each crate's tests pass on its base feature sets; the facade reaches the engines (GEN-008).
        grouped(
            Group::Host,
            check("features", c, false, 145, "cargo xtask features\n"),
        ),
        grouped(
            Group::Host,
            reading(FFI_INPUTS, check("header", c, false, 20, HEADER)),
        ),
    ];
    for t in RUST_BARE_METAL {
        out.push(grouped(
            Group::Host,
            check(
                format!("no-std-{t}"),
                c,
                false,
                6,
                format!(
                "cargo build --locked -p aldis --no-default-features --features full --target {t}\n\
                 cargo clippy --locked -p aldis --no-default-features --features full --target {t}\n\
                 cargo build --locked -p aldis-ffi --no-default-features \
                 --features panic-handler,full --target {t} --release\n\
                 # The C ABI static library needs no heap, threads, or C runtime (CABI-004).\n\
                 cargo xtask ffi-imports {t}\n"
                ),
            ),
        ));
    }
    out.extend([
        grouped(
            Group::Cross,
            reading(
                RUST_TEST_INPUTS,
                check("big-endian", c, false, 187, BIG_ENDIAN),
            ),
        ),
        grouped(Group::Cross, check("layers", c, false, 1, LAYERS)),
        // The shell scripts: shellcheck, 100 bytes a line, and their own tests, and the workflows:
        // actionlint and zizmor (VER-071). The
        // duration is the local one until the hosted runs measure it.
        grouped(
            Group::Cross,
            reading(SHELL_INPUTS, check("shell", c, false, 90, SHELL)),
        ),
        grouped(Group::Coverage, refapp_check(c)),
        grouped(
            Group::Coverage,
            check("fuzz-smoke", c, false, 14, "cargo xtask fuzz smoke\n"),
        ),
    ]);
    out.extend(RUST_BARE_METAL.iter().map(|t| exerciser_check(t)));
    // The worst-case stack of every entry point within its budget, the call graph complete
    // (VER-011, GEN-022; M2 plan WP-7). Per target, the C ABI library and the exerciser on the
    // tooling nightly with `core` from source: about 35 s per target from a warm cache on a
    // macOS host; the duration is an estimate until the GitHub-hosted runs measure it.
    out.push(grouped(
        Group::Embedded,
        reading(
            STACK_INPUTS,
            check("stack", c, false, 126, "cargo xtask stack\n"),
        ),
    ));
    out.push(grouped(
        Group::Embedded,
        Check {
            gating: false,
            ..check("rust-sparc-leon3", c, false, 67, RUST_LEON3)
        },
    ));
    out.push(ffi_miri_check());
    out.push(ffi_miri_lib_check());
    // The Kani proof harnesses (OI-42, docs/verification/formal-verification.md): reported, not gating,
    // and run only at night (maintainer decision 2026-10-24).
    out.push(Check {
        gating: false,
        nightly: true,
        ..reading(
            KANI_INPUTS,
            check("kani", c, false, 641, "cargo xtask kani\n"),
        )
    });
    out.push(verus_check());
    out.extend(c_sanitizer_checks());
    out.extend([
        grouped(
            Group::Coverage,
            check("coverage", c, false, 170, "cargo xtask coverage\n"),
        ),
        // Spec lint, links, vectors, and traces: it reads every part of the tree.
        grouped(
            Group::Coverage,
            reading(Inputs::Everything, check("spec", c, false, 32, SPEC)),
        ),
        grouped(Group::Cross, check("deny", c, false, 2, DENY)),
    ]);
    out
}

/// Standalone Verus deductive proofs (OI-42 option (b), `docs/verification/formal-verification.md`
/// §10): gating PR check (~2 s).
fn verus_check() -> Check {
    grouped(
        Group::Host,
        reading(
            VERUS_INPUTS,
            check("verus", Host::Container, false, 5, "cargo xtask verus\n"),
        ),
    )
}

/// The check of the C ABI under sanitizers (VER-026; m5 plan D4): the C vector harness under
/// `ASan` and `UBSan`. The duration is an estimate until the hosted runs measure it.
fn c_sanitizer_checks() -> Vec<Check> {
    let c = Host::Container;
    vec![grouped(
        Group::Host,
        reading(
            SANITIZER_INPUTS,
            check("c-sanitizers", c, false, 40, C_SANITIZERS_SCRIPT),
        ),
    )]
}

/// The durations of the two Miri checks, from the logs of the hosted verification runs
/// 42379660267 and 42382085361 (`x86_64`). In the first, the integration binaries took 357.6 s
/// under Miri (`sync` 319.7 s) and the `--lib` unit tests 118.6 s; each check bears about 20 s
/// of set-up. In the second, `ffi-miri` took 408.6 s with the whole of `sync`. One test of
/// `sync`, `a_frame_of_the_largest_length_goes_through_attach_randomize_and_search`, takes about
/// 315 s of that (1945.6 s of 1951.4 s locally on aarch64 macOS, the other five tests 5.8 s), so
/// the gating check, which skips it under Miri (`cfg_attr(miri, ignore)`), takes about 95 s and
/// the nightly-only check, which runs it with `--ignored`, 140 + 315 = 455 s.
const MIRI_SECS: u16 = 95;
const MIRI_LIB_SECS: u16 = 455;

/// The check `ffi-miri`: gating, run when its inputs change (maintainer decision 2026-11-07,
/// after the nightly of issue #310 found in a test a finding that had merged without Miri; it
/// amends m5 plan D4). It runs the integration tests of `aldis-ffi` under Miri, leaving out
/// `--lib` and the one slow test of `sync`, which are in the nightly-only check `ffi-miri-lib`,
/// and `vectors`, which takes about two hours and runs weekly
/// (`.github/workflows/miri-weekly.yml`). At about 95 s it still fits the `coverage` group
/// (VER-067): that group sums to about 320 s of estimates, against about 310 s for `host` and
/// `cross`, so the check adds at most a few seconds to the longest group.
fn ffi_miri_check() -> Check {
    grouped(
        Group::Coverage,
        reading(
            MIRI_INPUTS,
            check(
                "ffi-miri",
                Host::Container,
                false,
                MIRI_SECS,
                FFI_MIRI_SCRIPT,
            ),
        ),
    )
}

/// The check `ffi-miri-lib`: the unit tests of `aldis-ffi` and the integration tests that the gating
/// check skips (today one, about 5 minutes under Miri) under Miri, nightly-only and
/// non-gating like `kani` (maintainer decision 2026-11-07: Miri over all of `aldis-ffi` in the
/// gate took too long). Same inputs as `ffi-miri`.
fn ffi_miri_lib_check() -> Check {
    Check {
        gating: false,
        nightly: true,
        ..reading(
            MIRI_INPUTS,
            check(
                "ffi-miri-lib",
                Host::Container,
                false,
                MIRI_LIB_SECS,
                FFI_MIRI_LIB_SCRIPT,
            ),
        )
    }
}

/// The exerciser check of `target`, in the group that balances the groups by their measured
/// durations (VER-067).
fn exerciser_check(target: &str) -> Check {
    let (group, secs) = match target {
        "thumbv7em-none-eabihf" => (Group::Embedded, 31),
        "armv7r-none-eabihf" => (Group::Embedded, 30),
        _ => (Group::Cross, 30),
    };
    grouped(
        group,
        check(
            format!("exerciser-{target}"),
            Host::Container,
            false,
            secs,
            exerciser(target),
        ),
    )
}

/// The exerciser check of one bare-metal target: the panic-freedom link check, its canary, and
/// the vector run under QEMU (VER-010, M1 D6). The QEMU command of each target is its runner in
/// `exerciser/.cargo/config.toml`.
fn exerciser(target: &str) -> String {
    format!(
        "cd exerciser\n\
         # Panic-freedom link check (VER-010).\n\
         cargo build --release --locked --target {target}\n\
         cargo clippy --release --locked --target {target}\n\
         # Canary: a reachable panic must fail the link.\n\
         if cargo build --release --locked --target {target} --features inject-panic \
         2> \"$RUNNER_TEMP/canary.log\"; then\n\
         \x20 echo 'exerciser linked with a reachable panic; the VER-010 check is broken' >&2\n\
         \x20 exit 1\n\
         fi\n\
         grep -q aldis_panic_is_unreachable \"$RUNNER_TEMP/canary.log\"\n\
         echo 'canary failed to link, as it should'\n\
         # Every vector case on the target under QEMU, through semihosting (M1 D6). QEMU can\n\
         # misbehave on a busy host (m0 plan risk table): one retry, each run time-limited.\n\
         timeout 120 cargo run --release --locked --target {target} \\\n\
         \x20 || timeout 120 cargo run --release --locked --target {target}\n"
    )
}

/// The LEON3 (SPARC V8) check, reported against OI-08 and never a gate (docs/06-verification.md
/// §4). `sparc-unknown-none-elf` is tier 3, so `core` is built from source on the tooling
/// nightly (`-Z build-std`, RS-002) for `-C target-cpu=leon3`. The library builds as in
/// `no-std-<target>`, and the exerciser runs as in `exerciser-<target>`: the panic-freedom link
/// check, its canary, and every vector case under QEMU `leon3_generic` (VER-010). The linker
/// and the QEMU command are in `exerciser/.cargo/config.toml`.
const RUST_LEON3: &str = r#"
# Reported against OI-08, never a gate.
t=sparc-unknown-none-elf
nightly="$(cat tooling-nightly)"
std=(-Z build-std=core)
# The CPU flag of exerciser/.cargo/config.toml, set again in
# CARGO_TARGET_SPARC_UNKNOWN_NONE_ELF_RUSTFLAGS together with $host_flags (such as CI's
# `-D warnings`). It is the flags of this target alone, not RUSTFLAGS: RUSTFLAGS also reaches the
# host rustc that `cargo metadata` (clippy's `multiple_crate_versions`) queries, and on an
# aarch64 host `-C target-cpu=leon3` makes that rustc fail with "target feature `neon` must be
# enabled" (nightly of 2026-11-11). Deliberate loss: build scripts and proc macros, host units
# under `--target`, no longer get $host_flags; the host flags can reach them only through
# RUSTFLAGS, and that is the leak. A non-gating check accepts it. xtask, a host build, keeps
# the flags it had.
host_flags="${RUSTFLAGS:-}"
unset RUSTFLAGS
export CARGO_TARGET_SPARC_UNKNOWN_NONE_ELF_RUSTFLAGS="$host_flags -C target-cpu=leon3"
cargo +"$nightly" build "${std[@]}" -p aldis --no-default-features --features full --target $t
cargo +"$nightly" clippy "${std[@]}" -p aldis --no-default-features --features full --target $t
cargo +"$nightly" build "${std[@]}" -p aldis-ffi --no-default-features \
  --features panic-handler,full --target $t --release
# CABI-004 is reported, not checked, on this target: the compiler_builtins that build-std makes
# for 32-bit SPARC refers to the quad-float routines of the SPARC ABI (_Q_add, ...), which
# nothing in the archive defines (OI-08).
env -u CARGO_TARGET_SPARC_UNKNOWN_NONE_ELF_RUSTFLAGS RUSTFLAGS="$host_flags" cargo xtask ffi-imports $t || echo "ffi-imports $t: CABI-004 not met (OI-08)"
cd exerciser
# Panic-freedom link check (VER-010).
cargo +"$nightly" build "${std[@]}" --release --locked --target $t
cargo +"$nightly" clippy "${std[@]}" --release --locked --target $t
# Canary: a reachable panic must fail the link.
if cargo +"$nightly" build "${std[@]}" --release --locked --target $t --features inject-panic \
     2> "$RUNNER_TEMP/canary.log"; then
  echo 'exerciser linked with a reachable panic; the VER-010 check is broken' >&2
  exit 1
fi
grep -q aldis_panic_is_unreachable "$RUNNER_TEMP/canary.log"
echo 'canary failed to link, as it should'
# Every vector case under QEMU leon3_generic: one retry, each run time-limited.
timeout 120 cargo +"$nightly" run "${std[@]}" --release --locked --target $t \
  || timeout 120 cargo +"$nightly" run "${std[@]}" --release --locked --target $t
"#;

const fn cpp() -> Vec<Check> {
    Vec::new()
}

pub(crate) const FMT: &str = "\
cargo fmt --all --check
# The exerciser, fuzz targets, and cross-checks are separate workspaces.
cargo fmt --all --check --manifest-path exerciser/Cargo.toml
cargo fmt --all --check --manifest-path fuzz/Cargo.toml
cargo fmt --all --check --manifest-path crosscheck/Cargo.toml
";

// The workspace builds of the checks pass `--locked`, so that a commit whose `Cargo.lock` is
// stale fails instead of being resolved again in the checkout; `verify inside` refuses a checkout
// that building xtask changed before any check ran (`inside::unchanged`), which is how a stale
// root `Cargo.lock` shows there, since `cargo xtask` itself does not pass `--locked`.
pub(crate) const CLIPPY: &str = "\
cargo clippy --locked --workspace --all-features --all-targets
cargo doc --locked --workspace --all-features --no-deps
# Fuzz targets build on stable; only running them needs nightly (RS-002).
cargo clippy --locked --manifest-path fuzz/Cargo.toml --all-targets
cargo clippy --locked --manifest-path crosscheck/Cargo.toml --all-targets
";

pub(crate) const TEST: &str = "cargo test --locked --workspace --all-features\n";

const FFI_MIRI_SCRIPT: &str = r#"
# Every integration test of aldis-ffi but `vectors` under Miri on the tooling nightly, Stacked
# Borrows (VER-026, GEN-071; m5 plan D4): the unit tests and every test marked
# `cfg_attr(miri, ignore)` (today one in `sync`) are the nightly check `ffi-miri-lib`, and
# `vectors`, which takes about two hours, runs weekly (.github/workflows/miri-weekly.yml).
# Isolation is off: the tests read test-vectors/.
nightly="$(cat tooling-nightly)"
# The sysroot goes into a fresh directory, not the one the image builds (`cargo miri setup`,
# Containerfile): that one never matches the builder's hash, so every run rebuilds it, by renaming
# over it, and on a runner whose overlay filesystem refuses that rename the build fails with
# "detected a concurrent sysroot build with different settings" (run 43542616543). A directory
# that does not exist needs no replacing.
sysroot_dir="$(mktemp -d)"
export MIRI_SYSROOT="$sysroot_dir/sysroot"
cargo +"$nightly" miri setup
tests=()
for f in crates/aldis-ffi/tests/*.rs; do
  name="$(basename "$f" .rs)"
  [ "$name" = vectors ] || tests+=(--test "$name")
done
MIRIFLAGS="-Zmiri-disable-isolation" \
  cargo +"$nightly" miri test --locked -p aldis-ffi "${tests[@]}"
"#;

const FFI_MIRI_LIB_SCRIPT: &str = r#"
# The unit tests of aldis-ffi, and the integration tests that the gate skips under Miri
# (`cfg_attr(miri, ignore)`; today the largest-frame test of `sync`, about 5 minutes), under Miri
# on the tooling nightly, Stacked Borrows (VER-026, GEN-071). The ignored run takes the test list
# of the gating script, so it covers whatever that skips. Nightly-only: the gate runs the other
# integration tests (`ffi-miri`).
nightly="$(cat tooling-nightly)"
# Fresh sysroot, as in `ffi-miri`.
sysroot_dir="$(mktemp -d)"
export MIRI_SYSROOT="$sysroot_dir/sysroot"
cargo +"$nightly" miri setup
tests=()
for f in crates/aldis-ffi/tests/*.rs; do
  name="$(basename "$f" .rs)"
  [ "$name" = vectors ] || tests+=(--test "$name")
done
MIRIFLAGS="-Zmiri-disable-isolation" \
  cargo +"$nightly" miri test --locked -p aldis-ffi --lib
MIRIFLAGS="-Zmiri-disable-isolation" \
  cargo +"$nightly" miri test --locked -p aldis-ffi "${tests[@]}" -- --ignored
"#;

const C_SANITIZERS_SCRIPT: &str = "\
# The C vector harness of aldis-ffi, built with -fsanitize=address,undefined by the pinned clang,
# runs the shared vectors through the C ABI (VER-026). It prints the compiler it ran. Clang only,
# by decision of the maintainer (2026-11-05): GCC stays in the header checks (VER-050).
cargo xtask header sanitizers clang
";

const HEADER: &str = "\
# The committed C header is a fresh generation by the pinned cbindgen (CABI-002), includes only
# <stdint.h>, <stddef.h>, and <stdbool.h>, and wraps its declarations in extern \"C\" (CABI-003).
cargo xtask header
# The static library on the host (CABI-001), and the header as C99, C11, C23, C++11,
# and C++17 with -Wall -Wextra -Wpedantic -Werror on the pinned GCC and Clang: a C program built
# against the library runs (CABI-003, VER-050).
cargo xtask header c-smoke gcc-14 g++-14
cargo xtask header c-smoke clang clang++
# The C++20 wrapper aldis.hpp of the engine handles, without exceptions and with -Wall -Wextra
# -Wpedantic -Werror: the engine-scenario vectors of COP-1 and the link engines run through it,
# and a capacity that differs from the library's does not compile (CABI-072, CABI-030).
cargo xtask header cpp-engines g++-14
cargo xtask header cpp-engines clang++
# The CERT C checks of the pinned clang-tidy over the C code under crates/aldis-ffi/tests/c/
# and the README example (VER-051).
cargo xtask header c-tidy clang-tidy
";

const BIG_ENDIAN: &str = "\
# s390x under QEMU user mode, linked with the pinned cross GCC (VER-030, GEN-007).
export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=s390x-linux-gnu-gcc-14
export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER='qemu-s390x -L /usr/s390x-linux-gnu'
cargo test --locked --workspace --all-features --target s390x-unknown-linux-gnu
";

const LAYERS: &str = "\
cargo xtask layers
cargo xtask symbols
# refapp/ uses Aldis only through the facade, names no item of the codec-facing tier of
# aldis-core (GEN-082), and forbids unsafe (APP-100, APP-105, APP-168).
cargo xtask refapp-deps
# Only aldis-ffi may use unsafe code: every other crate forbids it at its roots and lowers
# the lint nowhere, and every manifest keeps the workspace table or its own deny or forbid
# (GEN-070, GEN-071, VER-002).
cargo xtask unsafe-forbid
# Layers 0-2 and the facade have no global mutable state, interior mutability, std/alloc, or
# extern blocks outside #[cfg(test)] / #[cfg(kani)] (GEN-031, GEN-032).
cargo xtask purity
";

const SHELL: &str = "\
# shellcheck, at most 100 bytes a line, every scripts/test-*, and actionlint and zizmor on the
# workflows (VER-071).
scripts/check-shell
";

/// The `refapp-harness` runs of the `refapp` check, in order: the step name of `cargo xtask check`,
/// the script comment, and the arguments of `cargo` (run in `refapp/`). The gate script
/// (`refapp_script`) and the default tier of `check` (`plan`) both read this list, so they cannot
/// drift (VER-068).
pub(crate) const REFAPP_HARNESS_RUNS: &[(&str, &str, &[&str])] = &[
    (
        "refapp gen-scenario",
        "Generated scenario files are current (APP-107).",
        &[
            "run",
            "-p",
            "refapp-harness",
            "--locked",
            "--",
            "gen-scenario",
            "--check",
        ],
    ),
    (
        "refapp check-golden",
        "Golden traces are canonical and reproduced (APP-080, APP-085).",
        &[
            "run",
            "-p",
            "refapp-harness",
            "--locked",
            "--",
            "check-golden",
        ],
    ),
    (
        "refapp compare",
        "",
        &["run", "-p", "refapp-harness", "--locked", "--", "compare"],
    ),
];

/// The `refapp` check.
fn refapp_check(c: Host) -> Check {
    reading(
        REFAPP_INPUTS,
        check("refapp", c, false, 11, refapp_script()),
    )
}

/// The script of the `refapp` check.
fn refapp_script() -> String {
    use std::fmt::Write as _;
    let mut s = String::from(
        "\
# refapp/ is its own workspace (docs/reference-application.md §9, APP-106).
cd refapp
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked
cargo test --workspace --locked
# Flight node, bare metal (APP-102).
cargo build -p refapp-flight --target thumbv7em-none-eabihf --locked
cargo clippy -p refapp-flight --target thumbv7em-none-eabihf --locked
",
    );
    for (_, note, args) in REFAPP_HARNESS_RUNS {
        if !note.is_empty() {
            let _ = writeln!(s, "# {note}");
        }
        let _ = writeln!(s, "cargo {}", args.join(" "));
    }
    s.push_str(
        "# Bare-metal Cortex-M4F flight node under QEMU (A6, APP-004, APP-102).\n\
cargo fmt --manifest-path qemu/Cargo.toml --check\n\
cargo clippy --manifest-path qemu/Cargo.toml --release --locked --target thumbv7em-none-eabihf\n\
# Panic-freedom link check for refapp-flight (APP-102, VER-010 method).\n\
cargo build --manifest-path qemu/Cargo.toml --release --locked --target thumbv7em-none-eabihf\n\
if cargo build --manifest-path qemu/Cargo.toml --release --locked --target thumbv7em-none-eabihf \\\n\
     --features inject-panic 2> \"$RUNNER_TEMP/refapp-qemu-canary.log\"; then\n\
  echo 'refapp-qemu linked with a reachable panic; the APP-102 check is broken' >&2\n\
  exit 1\n\
fi\n\
grep -q aldis_panic_is_unreachable \"$RUNNER_TEMP/refapp-qemu-canary.log\"\n\
# Reproduce every golden trace byte-for-byte on bare-metal Cortex-M4F QEMU (APP-004).\n\
qemu_elf=\"${CARGO_TARGET_DIR:-qemu/target}/thumbv7em-none-eabihf/release/refapp-qemu\"\n\
harness=\"${CARGO_TARGET_DIR:-target}/debug/refapp-harness\"\n\
for f in golden/*.jsonl; do\n\
  case_id=\"$(basename \"$f\" .jsonl)\"\n\
  timeout 60 \"$harness\" run-node \"$case_id\" --out \"$RUNNER_TEMP/qemu-runs\" stdio qemu-system-arm \\\n\
    -cpu cortex-m4 -machine mps2-an386 -nographic -monitor none -serial stdio \\\n\
    -semihosting-config enable=on,target=native \\\n\
    -kernel \"$qemu_elf\" >/dev/null\n\
  cmp -s \"$f\" \"$RUNNER_TEMP/qemu-runs/${case_id}.jsonl\"\n\
done\n\
cd ..\n\
# The sequence diagram of README.md is decoded from the golden trace refapp/golden/a3-uplink-loss.jsonl and its demo\n\
# output from a fresh run compared with that trace (APP-153, APP-154). Inputs: that trace (under `refapp/**`) and README.md (`README_DIAGRAM`).\n\
cargo xtask readme-diagram\n\
",
    );
    s
}

const SPEC: &str = "\
cargo xtask spec-lint
cargo xtask links
cargo xtask vectors validate
# The files of test-vectors/cop1/ and test-vectors/link/ are what their independent models write (TV-023).
cargo xtask vectors generated
cargo xtask vectors schema --check
# The field catalogue of docs/03-api-model.md §9.1 and the files generated from it (API-082).
cargo xtask fields
# The error catalogue of docs/03-api-model.md §9 and the C ABI status codes generated from it (CABI-020).
cargo xtask status
# The header layouts of docs/reference/header-layouts.md, probed from the codec encoders (VER-072).
cargo xtask layouts
# The SANA registry snapshots of specs/sana/ and the tables generated from them (M2 plan D13).
cargo xtask sana
# The per-crate registrations (coverage, features, mutants, exerciser, layers, fuzz matrix,
# vector index) agree (docs/milestones/checklists.md).
cargo xtask consistency
# No bare integer in the public API of a codec or engine crate unless exempted with a reason (RS-020).
cargo xtask rs020
# Every loop of the library code is bounded by construction or carries a `// bound:` comment (GEN-022).
cargo xtask loops
# Every `wrapping_*` call of the library code carries a `// wrap:` reason comment (GEN-020).
cargo xtask wrapping
# Every test module of a coverage-measured crate carries coverage(off) (VER-024).
cargo xtask coverage-off
# Every restricted type of a codec crate has a property test naming it (RS-020, VER-023).
cargo xtask restricted
# Every reference of the hazard analysis and the assurance case resolves (VER-065, VER-066).
cargo xtask assurance --strict
# Independent cross-check of the vectors (VER-040); fails on any disagreement. Its own tests
# first: the harness must report a difference it is shown.
cargo test --manifest-path crosscheck/Cargo.toml
cargo run --manifest-path crosscheck/Cargo.toml
# M0 is closed: every in-scope requirement must keep an artefact (VER-020).
cargo xtask trace --scope m0 --strict
# M1 is closed: every in-scope requirement must keep an artefact (VER-020, m1 plan D8).
cargo xtask trace --scope m1 --strict
# M2 is closed: every in-scope requirement must keep an artefact (VER-020, m2 plan D1).
cargo xtask trace --scope m2 --strict
# M3 is closed: every in-scope requirement must keep an artefact (VER-020, m3 plan D1).
cargo xtask trace --scope m3 --strict
# M4 is closed: every in-scope requirement must keep an artefact (VER-020, m4 plan D1).
cargo xtask trace --scope m4 --strict
# M5 is closed: every in-scope requirement must keep an artefact (VER-020, m5 plan D1).
cargo xtask trace --scope m5 --strict
# M6 is closed: every in-scope requirement must keep an artefact (VER-020, m6 plan D7).
cargo xtask trace --scope m6 --strict
# A1 is closed: every in-scope requirement must keep an artefact (VER-020, a1 plan D2).
cargo xtask trace --scope a1 --strict
# A2 is closed: every in-scope requirement must keep an artefact (VER-020, a2 plan D1).
cargo xtask trace --scope a2 --strict
# A3 is closed: every in-scope requirement must keep an artefact (VER-020, a3 plan D1).
cargo xtask trace --scope a3 --strict
# AINT is closed: every in-scope requirement must keep an artefact (VER-020, aint plan D3).
cargo xtask trace --scope aint --strict
# A4 is closed: every in-scope requirement must keep an artefact (VER-020, a4 plan D1).
cargo xtask trace --scope a4 --strict
";

const DENY: &str = "\
cargo deny --all-features check
# The reference application's own workspace, same policy (APP-106).
cargo deny --manifest-path refapp/Cargo.toml --all-features --log-level info check
# The cross-check workspace's own deny.toml: the root policy plus the exceptions recorded in
# docs/verification/cross-checks.md §1.
cargo deny --manifest-path crosscheck/Cargo.toml --all-features --log-level info check
";

#[cfg(test)]
mod tests {
    use super::*;

    // req: VER-056
    #[test]
    fn names_are_unique_and_stable() {
        let checks = all();
        let mut names: Vec<&str> = checks.iter().map(|c| c.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), checks.len());
        assert!(names.iter().all(|n| {
            n.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        }));
    }

    // req: VER-056
    #[test]
    fn the_run_order_puts_the_quickest_gating_checks_first() {
        let table = all();
        let order = run_order();
        // Every check once.
        let mut a: Vec<&str> = table.iter().map(|c| c.name.as_str()).collect();
        let mut b: Vec<&str> = order.iter().map(|c| c.name.as_str()).collect();
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a, b);
        // The gating checks, then the non-gating ones, each by typical duration, ties in table
        // order.
        let gating = order.iter().take_while(|c| c.gating).count();
        assert!(order[gating..].iter().all(|c| !c.gating));
        assert_eq!(gating, table.iter().filter(|c| c.gating).count());
        let index = |name: &str| table.iter().position(|c| c.name == name).unwrap();
        for part in [&order[..gating], &order[gating..]] {
            for w in part.windows(2) {
                assert!(
                    (w[0].secs, index(&w[0].name)) < (w[1].secs, index(&w[1].name)),
                    "{} before {}",
                    w[0].name,
                    w[1].name
                );
            }
        }
        // The checks that fail in seconds come before the builds; kani is last.
        let at = |name: &str| order.iter().position(|c| c.name == name).unwrap();
        for quick in ["fmt", "layers", "deny", "header"] {
            for slow in ["clippy", "test", "spec", "coverage"] {
                assert!(at(quick) < at(slow), "{quick} before {slow}");
            }
        }
        assert_eq!(order.last().map(|c| c.name.as_str()), Some("kani"));
    }

    // req: VER-056, VER-059
    #[test]
    fn only_kani_and_ffi_miri_lib_are_nightly_only_and_they_do_not_gate() {
        let nightly: Vec<Check> = all().into_iter().filter(|c| c.nightly).collect();
        let names: Vec<&str> = nightly.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["ffi-miri-lib", "kani"]);
        for c in &nightly {
            assert!(!c.gating, "{}", c.name);
            assert_eq!(c.host, Host::Container, "{}", c.name);
        }
    }

    // req: VER-056
    #[test]
    fn only_the_leon3_kani_and_miri_lib_checks_are_non_gating() {
        let non_gating: Vec<String> = all()
            .into_iter()
            .filter(|c| !c.gating)
            .map(|c| c.name)
            .collect();
        assert_eq!(non_gating, ["rust-sparc-leon3", "ffi-miri-lib", "kani"]);
    }

    // req: VER-067
    #[test]
    fn every_check_a_hosted_run_makes_is_in_one_group() {
        for c in all() {
            // Only these two are in no group: the macOS check and the nightly-only proofs.
            let ungrouped = c.host == Host::MacOs || c.nightly;
            assert_eq!(c.group.is_none(), ungrouped, "{}", c.name);
        }
        for g in Group::ALL {
            assert!(all().iter().any(|c| c.group == Some(g)), "{}", g.name());
            assert_eq!(Group::parse(g.name()), Some(g));
        }
        assert_eq!(Group::parse("kani"), None);
    }

    // req: VER-010, VER-056
    #[test]
    fn the_rust_leon3_check_builds_links_and_runs_on_the_tooling_nightly() {
        let check = all()
            .into_iter()
            .find(|c| c.name == "rust-sparc-leon3")
            .unwrap();
        assert_eq!(check.host, Host::Container);
        assert!(!check.cpp);
        assert_eq!(check.inputs, Inputs::Paths(&[&RUN, &RUST]));
        for path in [
            "exerciser/src/target.rs",
            "exerciser/link-leon3.x",
            "exerciser/.cargo/config.toml",
            "crates/aldis-core/src/lib.rs",
            "test-vectors/spp/encode.json",
            "tooling-nightly",
            "xtask/verify/Containerfile",
        ] {
            assert!(check.inputs.contains(path), "{path}");
        }
        assert!(!check.inputs.contains("cpp/src/x.cpp"));
        let s = &check.script;
        assert!(s.contains(r#"nightly="$(cat tooling-nightly)""#));
        assert!(s.contains("std=(-Z build-std=core)"));
        assert!(s.contains("-C target-cpu=leon3"));
        // The CPU flag is the target's own variable: RUSTFLAGS would reach the host rustc of
        // `cargo metadata`, which fails on an aarch64 host.
        assert!(s.contains(
            r#"CARGO_TARGET_SPARC_UNKNOWN_NONE_ELF_RUSTFLAGS="$host_flags -C target-cpu=leon3""#
        ));
        assert!(s.contains("\nunset RUSTFLAGS\n"));
        assert!(!s.contains(r"export RUSTFLAGS="));
        assert!(s.contains("--no-default-features --features full --target $t"));
        // The static library keeps every function: `full` is not a default of a `--no-default-features` build.
        assert!(s.contains("--features panic-handler,full --target $t --release"));
        assert!(s.contains("--features inject-panic"));
        assert!(s.contains("grep -q aldis_panic_is_unreachable"));
        assert!(s.contains(r#"timeout 120 cargo +"$nightly" run "${std[@]}" --release"#));
        // xtask, a host build, runs without the LEON3 CPU flag.
        assert!(s.contains(r#"RUSTFLAGS="$host_flags" cargo xtask ffi-imports $t"#));
        assert!(s.contains("env -u CARGO_TARGET_SPARC_UNKNOWN_NONE_ELF_RUSTFLAGS RUSTFLAGS="));
        // Every other cargo command of the check builds core from source on the nightly.
        for line in s.lines().filter(|l| l.contains("cargo +")) {
            assert!(line.contains(r#"cargo +"$nightly" "#), "{line}");
            assert!(line.contains(r#""${std[@]}""#), "{line}");
        }
    }

    // req: VER-056
    #[test]
    fn inputs_of_every_check() {
        for c in all() {
            let lists: &[&PathList] = match c.inputs {
                Inputs::Everything => {
                    assert_eq!(c.name, "spec");
                    continue;
                }
                Inputs::Paths(lists) => lists,
            };
            assert!(lists.contains(&&RUN), "{}", c.name);
            for only in SPEC_ONLY {
                assert!(!lists.contains(&only), "{} {}", c.name, only.name);
            }
            if c.name == "header" {
                assert_eq!(lists, [&RUN, &FFI]);
                continue;
            }
            if c.name == "kani" {
                assert_eq!(lists, [&RUN, &KANI]);
                continue;
            }
            if c.name == "verus" {
                assert_eq!(lists, [&RUN, &VERUS]);
                continue;
            }
            if c.name == "c-sanitizers" {
                assert_eq!(lists, [&RUN, &C_SANITIZERS_LIST]);
                continue;
            }
            if matches!(c.name.as_str(), "ffi-miri" | "ffi-miri-lib") {
                assert_eq!(lists, [&RUN, &FFI_MIRI_LIST]);
                continue;
            }
            if c.name == "stack" {
                assert_eq!(lists, [&RUN, &STACK]);
                continue;
            }
            if c.name == "refapp" {
                assert_eq!(lists, [&RUN, &RUST, &README_DIAGRAM]);
                continue;
            }
            if c.name == "shell" {
                assert_eq!(lists, [&RUN, &SCRIPTS, &WORKFLOWS]);
                continue;
            }
            assert_eq!(lists.contains(&&CPP), c.cpp, "{}", c.name);
            assert_eq!(lists.contains(&&RUST), !c.cpp, "{}", c.name);
            let tests = matches!(c.name.as_str(), "test" | "test-macos" | "big-endian");
            assert_eq!(lists.contains(&&XTASK_TESTS), tests, "{}", c.name);
        }
    }

    // req: VER-056
    #[test]
    fn every_check_reads_the_image_inputs() {
        for path in super::super::image::INPUTS {
            assert!(RUN.contains(path), "{path}");
        }
    }

    // req: VER-056
    #[test]
    fn documentation_is_an_input_of_spec_only() {
        let docs = [
            "docs/06-verification.md",
            "docs/milestones/m2-plan.md",
            "docs/process/pr-body.md",
            "AGENTS.md",
            "CHANGELOG.md",
            "specs/README.md",
            "specs/manifest.tsv",
        ];
        for path in docs {
            assert!(DOCS.contains(path), "{path}");
            for c in all() {
                assert_eq!(
                    c.inputs.contains(path),
                    c.name == "spec",
                    "{path}: {}",
                    c.name
                );
            }
        }
        // README.md is documentation, and also an input of `refapp` (its sequence diagram, APP-153).
        assert!(DOCS.contains("README.md"));
        for c in all() {
            assert_eq!(
                c.inputs.contains("README.md"),
                matches!(c.name.as_str(), "spec" | "refapp"),
                "README.md: {}",
                c.name
            );
        }
        let not_docs = [
            "crates/aldis-spp/README.md",
            "cpp/README.md",
            "refapp/README.md",
            "refapp/golden/CHANGES.md",
            "test-vectors/README.md",
            "exerciser/README.md",
            "xtask/README.md",
            "specs/fetch.sh",
            ".github/pull_request_template.md",
            "docs.md/x",
        ];
        for path in not_docs {
            assert!(!DOCS.contains(path), "{path}");
        }
    }

    /// `path` with `.` and `..` resolved lexically, relative to the repository root.
    fn normalize(path: &std::path::Path) -> String {
        let mut out = std::path::PathBuf::new();
        for part in path.components() {
            match part {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other @ (std::path::Component::Prefix(_)
                | std::path::Component::RootDir
                | std::path::Component::Normal(_)) => out.push(other),
            }
        }
        crate::repo::rel(&out)
    }

    // req: VER-056
    #[test]
    fn every_included_file_is_an_input_of_the_rust_checks() {
        // A file that Rust code includes is read by every check that builds it.
        let rust = Inputs::Paths(&[&RUN, &RUST]);
        let macros = [
            concat!("include_", "str!(\""),
            concat!("include_", "bytes!(\""),
        ];
        let mut seen = 0;
        for file in crate::repo::files(".", &["rs"]) {
            if DOCS.contains(&crate::repo::rel(&file)) {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            for mac in macros {
                for (at, _) in text.match_indices(mac) {
                    let tail = &text[at + mac.len()..];
                    let Some(end) = tail.find('"') else { continue };
                    let dir = file.parent().unwrap_or(&file);
                    let target = normalize(&dir.join(&tail[..end]));
                    assert!(rust.contains(&target), "{}: {target}", file.display());
                    seen += 1;
                }
            }
        }
        assert!(seen > 0, "no include_str! found");
    }

    // req: CABI-002, CABI-072, VER-056
    #[test]
    fn the_header_check_reads_the_ffi_crates_and_the_header() {
        let header = all().into_iter().find(|c| c.name == "header").unwrap();
        for path in [
            "crates/aldis-ffi/src/spp.rs",
            "crates/aldis-ffi/cbindgen.toml",
            "crates/aldis-ffi/capacities.toml",
            "crates/aldis-spp/src/view.rs",
            "crates/aldis-tm/src/lib.rs",
            "include/aldis/aldis.h",
            "xtask/src/header.rs",
            "xtask/verify/Containerfile",
        ] {
            assert!(header.inputs.contains(path), "{path}");
        }
        assert!(!header.inputs.contains("test-vectors/spp/encode.json"));
        assert!(!header.inputs.contains("cpp/src/x.cpp"));
        assert!(header.script.contains("cargo xtask header\n"));
        assert!(header.script.contains("c-smoke gcc-14 g++-14"));
        assert!(header.script.contains("c-smoke clang clang++"));
        assert!(header.script.contains("c-tidy clang-tidy"));
        // CABI-072: the C++ wrapper's tests and the vectors they run are inputs of the check.
        for path in [
            "include/aldis/aldis.hpp",
            "crates/aldis-ffi/tests/cpp/engines.cpp",
            "test-vectors/cop1/scenarios/fop1_table.json",
            "test-vectors/link/send/channel_mux_tm.json",
        ] {
            assert!(header.inputs.contains(path), "{path}");
        }
        assert!(header.script.contains("cpp-engines g++-14"));
        assert!(header.script.contains("cpp-engines clang++"));
    }

    // req: VER-011, VER-056
    #[test]
    fn the_stack_check_reads_the_library_its_budgets_and_the_nightly() {
        let stack = all().into_iter().find(|c| c.name == "stack").unwrap();
        assert!(stack.gating && !stack.nightly);
        for path in [
            "crates/aldis-core/src/crc.rs",
            "crates/aldis-ffi/src/tc.rs",
            "crates/aldis-ffi/capacities.toml",
            "xtask/stack-budgets.toml",
            "xtask/src/stack.rs",
            "tooling-nightly",
            "Cargo.lock",
        ] {
            assert!(stack.inputs.contains(path), "{path}");
        }
        for path in [
            "exerciser/src/main.rs",
            "exerciser/build.rs",
            "test-vectors/spp/encode.json",
        ] {
            assert!(stack.inputs.contains(path), "{path}");
        }
        for path in [
            "cpp/src/x.cpp",
            "docs/06-verification.md",
            "include/aldis/aldis.h",
        ] {
            assert!(!stack.inputs.contains(path), "{path}");
        }
        assert_eq!(stack.script, "cargo xtask stack\n");
    }

    // req: VER-010, GEN-021
    #[test]
    fn every_exerciser_check_links_the_canary_and_runs_under_qemu() {
        for target in RUST_BARE_METAL {
            let name = format!("exerciser-{target}");
            let check = all().into_iter().find(|c| c.name == name);
            let script = check.map_or_default(|c| c.script);
            assert!(script.contains("--features inject-panic"), "{name}");
            assert!(
                script.contains(&format!(
                    "timeout 120 cargo run --release --locked --target {target}"
                )),
                "{name}"
            );
        }
    }

    // req: VER-022, VER-056
    #[test]
    fn the_fuzz_smoke_check_reads_rust_and_gates() {
        let fuzz_smoke = all().into_iter().find(|c| c.name == "fuzz-smoke").unwrap();
        assert!(fuzz_smoke.gating && !fuzz_smoke.nightly);
        for path in [
            "fuzz/fuzz_targets/ffi_decode.rs",
            "crates/aldis-core/src/crc.rs",
            "crates/aldis-ffi/src/tc.rs",
            "Cargo.lock",
        ] {
            assert!(fuzz_smoke.inputs.contains(path), "{path}");
        }
        assert!(!fuzz_smoke.inputs.contains("docs/06-verification.md"));
        assert_eq!(fuzz_smoke.script, "cargo xtask fuzz smoke\n");
    }
}
