//! One merged pull request: the data fetched for it (`Raw`) and the metrics computed from it
//! (`Pr`, VER-063). Everything here is a pure function of the fetched JSON, so that the tests
//! need no network.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::overhead::{self, Overhead};
use super::stages::{self, ApprovalKind, Stages};
use super::time;
use super::waits::{self, Commit, Waits};

/// The prefix of the marker line an agent's comments and reviews end with (AGENTS.md); a
/// conversation or inline comment that contains it is a reply, not a review. A review of the pull
/// request counts with it (#287). Matching the prefix recognizes both historical
/// `🤖 Generated with [Claude Code](...)` comments and other agents such as Gemini.
pub const MARKER: &str = "🤖 Generated with";

/// The commit status a published passing record sets (VER-058).
const STATUS: &str = "metal-ccsds/verify";

/// The top-level areas a change is reported by; every other path is `other`.
pub const AREAS: &[&str] = &["crates", "cpp", "xtask", "docs", "test-vectors", ".github"];

/// Check names whose suffix is a target or a compiler: their group is the prefix.
const GROUPED: &[&str] = &["no-std-", "exerciser-", "cpp-build-", "cpp-bare-metal-"];

/// Everything fetched for one pull request, as the GitHub REST API and git return it.
#[derive(Debug, Default)]
pub struct Raw {
    /// `pulls/{n}`.
    pub pull: Value,
    /// `pulls/{n}/files`.
    pub files: Vec<Value>,
    /// `pulls/{n}/commits`, oldest first.
    pub commits: Vec<Value>,
    /// `pulls/{n}/reviews`.
    pub reviews: Vec<Value>,
    /// `pulls/{n}/comments`: the inline review comments and their replies.
    pub review_comments: Vec<Value>,
    /// `issues/{n}/comments`: the conversation.
    pub issue_comments: Vec<Value>,
    /// Runs of the `verify.yml` workflow; those on other branches or commits are ignored.
    pub runs: Vec<Value>,
    /// The published evidence record of each commit that has one (`refs/notes/verify`).
    pub records: BTreeMap<String, Value>,
    /// The commit statuses of each commit that has a record.
    pub statuses: BTreeMap<String, Vec<Value>>,
    /// The issues and pull requests that `#N` in the description or a reply names (`issues/{n}`).
    pub issues: BTreeMap<u64, Value>,
    /// For each merge from `main`, the paths `git merge-tree` reports as conflicted.
    pub conflicts: BTreeMap<String, Vec<String>>,
    /// The maintainer's login: the repository owner's.
    pub maintainer: String,
    /// The record that a failed `verify.yml` run left in its artefact, by run ID.
    pub run_records: BTreeMap<u64, Value>,
    /// For each commit other than a merge, the paths it changes against its parent
    /// (`git diff-tree`), with, for a milestone plan, whether only its status rows changed.
    pub commit_files: BTreeMap<String, Vec<overhead::Changed>>,
}

/// One verification run of the pull request's commits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Run {
    /// `local` (a published record made on a contributor's machine) or `github` (a run of
    /// `verify.yml`, VER-060).
    pub kind: &'static str,
    /// The commit verified.
    pub commit: String,
    /// Wall time: the workflow run's, or the record's `started` to `finished`.
    pub seconds: Option<i64>,
    /// `success`, `failure`, `cancelled`, ... for a workflow run; `published` for a local record.
    pub result: String,
    /// When it started.
    pub started: Option<i64>,
    /// For a failed run whose record is known: the first gating check that failed.
    pub first_failure: Option<String>,
    /// And the seconds of the checks that ran after it.
    pub after_failure_s: Option<i64>,
}

/// A merge of `main` into the branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merge {
    /// The merge commit.
    pub commit: String,
    /// Its first parent, on the branch.
    pub ours: String,
    /// The parent that is not a commit of the pull request: from `main`.
    pub theirs: String,
    /// The paths that conflicted (`git merge-tree`), resolved in the merge commit.
    pub conflicts: Vec<String>,
}

/// What the published record of the pull request's head says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Final {
    /// `local` or `github`.
    pub source: String,
    /// Checks that ran (passed or failed).
    pub ran: usize,
    /// Checks skipped under the input rule (VER-056).
    pub skipped: Vec<String>,
    /// Checks reused from an earlier commit of the branch (VER-056).
    pub reused: Vec<String>,
    /// Checks not run (host-bound, or `--only`).
    pub not_run: Vec<String>,
}

/// The metrics of one merged pull request (VER-063).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pr {
    /// Its number.
    pub number: u64,
    /// Its title.
    pub title: String,
    /// Its head branch.
    pub branch: String,
    /// When it was opened.
    pub opened: i64,
    /// When it was merged.
    pub merged: i64,
    /// The earliest author date of its commits.
    pub first_commit: i64,
    /// Files changed.
    pub files: usize,
    /// Lines added.
    pub additions: u64,
    /// Lines removed.
    pub deletions: u64,
    /// Files changed per area of [`AREAS`] (and `other`).
    pub areas: BTreeMap<String, usize>,
    /// Its commits, merges included.
    pub commits: usize,
    /// Its verification runs, oldest first.
    pub runs: Vec<Run>,
    /// `metal-ccsds/verify` statuses set on its commits.
    pub statuses: usize,
    /// Milliseconds and number of runs per check group, over every published record of its
    /// commits, counting the checks that ran.
    pub check_ms: BTreeMap<String, (u64, usize)>,
    /// The record of its head commit, if one was published.
    pub final_record: Option<Final>,
    /// The merges of `main` into its branch.
    pub merges: Vec<Merge>,
    /// Reviews and review comments, not counting the agent's replies.
    pub reviews: usize,
    /// When the first of them arrived.
    pub first_review: Option<i64>,
    /// Commits other than merges authored after the first review: a finding was addressed.
    pub fix_commits: usize,
    /// Issues opened while the pull request was worked on and linked from its description or a
    /// reply: deferred findings.
    pub follow_ups: Vec<u64>,
    /// Its base branch.
    pub base: String,
    /// Its merged head commit.
    pub head: String,
    /// Its commits.
    pub shas: BTreeSet<String>,
    /// The parents of its commits that are not its commits: where it branched, and what it merged.
    pub outside_parents: BTreeSet<String>,
    /// The stages it passed.
    pub stages: Stages,
    /// The waits the process created.
    pub waits: Waits,
    /// The maintainer's events on it: reviews, their comments, and the merge.
    pub events: Vec<i64>,
    /// Its split between product and process, and its bookkeeping-only commits.
    pub overhead: Overhead,
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn time_of(v: &Value, key: &str) -> Option<i64> {
    v.get(key).and_then(Value::as_str).and_then(time::parse)
}

fn login(v: &Value) -> &str {
    v.get("user").map_or("", |u| str_of(u, "login"))
}

/// The group a check is reported in: its name, less a target or compiler suffix.
pub fn group(check: &str) -> &str {
    GROUPED
        .iter()
        .find(|p| check.starts_with(*p))
        .map_or(check, |p| p.trim_end_matches('-'))
}

/// The area of a changed path.
pub fn area(path: &str) -> &'static str {
    let top = path.split('/').next().unwrap_or("");
    AREAS
        .iter()
        .find(|a| **a == top && path.len() > top.len())
        .copied()
        .unwrap_or("other")
}

/// The numbers `#N` in `text`, in order, each once.
pub fn references(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    for (i, _) in text.match_indices('#') {
        // `#N` at a word start: not `abc#1` (an anchor) or `##` (a heading).
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'#') {
            continue;
        }
        let digits: String = text[i + 1..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        let next = text[i + 1 + digits.len()..].chars().next();
        if digits.is_empty() || next.is_some_and(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        if let Ok(n) = digits.parse::<u64>()
            && !out.contains(&n)
        {
            out.push(n);
        }
    }
    out
}

/// Whether a conversation comment is a review: not a reply of the agent, and opening with a
/// Markdown heading that says so (`## Review of …`, `## PR Review: …`). Reviews posted as a
/// review of the pull request need no such heading.
pub fn is_review_comment(comment: &Value) -> bool {
    let body = str_of(comment, "body");
    let first = body.lines().next().unwrap_or("").to_ascii_lowercase();
    !body.contains(MARKER)
        && first.starts_with('#')
        && first.contains("review")
        && !first.contains("response")
}

/// The texts in which the author links follow-ups: the description, and the author's comments
/// that are not reviews.
fn author_texts(raw: &Raw) -> Vec<&str> {
    let author = login(&raw.pull);
    let mut out = vec![str_of(&raw.pull, "body")];
    out.extend(
        raw.issue_comments
            .iter()
            .filter(|c| login(c) == author && !is_review_comment(c))
            .map(|c| str_of(c, "body")),
    );
    out.extend(
        raw.review_comments
            .iter()
            .filter(|c| login(c) == author && str_of(c, "body").contains(MARKER))
            .map(|c| str_of(c, "body")),
    );
    out
}

/// The `#N` that the description and the author's replies name, other than the pull request
/// itself: the issues to fetch to tell follow-ups from other links.
pub fn candidate_references(raw: &Raw) -> BTreeSet<u64> {
    let own = raw.pull.get("number").and_then(Value::as_u64);
    author_texts(raw)
        .into_iter()
        .flat_map(references)
        .filter(|n| Some(*n) != own)
        .collect()
}

/// The merges of `main` into the branch: commits with a parent that is not a commit of the pull
/// request. Conflicts are filled in from `raw.conflicts`.
pub fn merges(raw: &Raw) -> Vec<Merge> {
    let shas: BTreeSet<&str> = raw.commits.iter().map(|c| str_of(c, "sha")).collect();
    raw.commits
        .iter()
        .filter_map(|c| {
            let parents: Vec<&str> = c
                .get("parents")
                .and_then(Value::as_array)
                .map_or_default(|p| p.iter().map(|p| str_of(p, "sha")).collect());
            let (ours, rest) = parents.split_first()?;
            let theirs = rest.iter().find(|p| !shas.contains(*p))?;
            let commit = str_of(c, "sha").to_owned();
            Some(Merge {
                conflicts: raw.conflicts.get(&commit).cloned().unwrap_or_default(),
                commit,
                ours: (*ours).to_owned(),
                theirs: (*theirs).to_owned(),
            })
        })
        .collect()
}

/// The ID of the workflow run that made a record, from its source URL
/// (`…/actions/runs/<id>/attempts/<n>`).
fn record_run_id(record: &Value) -> Option<u64> {
    let source = record.get("source")?;
    let url = source.get("run")?.as_str()?;
    let rest = url.split("/actions/runs/").nth(1)?;
    rest.split('/').next()?.parse().ok()
}

fn record_source(record: &Value) -> &'static str {
    match record.get("source").map_or("", |s| str_of(s, "kind")) {
        "github-actions" => "github",
        _ => "local",
    }
}

/// The verification runs of the pull request's commits: the `verify.yml` runs on its branch and
/// commits, the records that a run not in that list published, and the records made locally.
fn runs(raw: &Raw, shas: &BTreeSet<&str>, branch: &str) -> Vec<Run> {
    let mut out = Vec::new();
    let mut ids = BTreeSet::new();
    let mut ordered: Vec<(i64, Run)> = Vec::new();
    for r in &raw.runs {
        let sha = str_of(r, "head_sha");
        if str_of(r, "head_branch") != branch || !shas.contains(sha) {
            continue;
        }
        if let Some(id) = r.get("id").and_then(Value::as_u64) {
            ids.insert(id);
        }
        let started = time_of(r, "run_started_at");
        let seconds = match (str_of(r, "status"), started, time_of(r, "updated_at")) {
            ("completed", Some(s), Some(e)) => Some(e - s),
            _ => None,
        };
        let result = r
            .get("conclusion")
            .and_then(Value::as_str)
            .unwrap_or_else(|| str_of(r, "status"));
        let failure = r
            .get("id")
            .and_then(Value::as_u64)
            .and_then(|id| raw.run_records.get(&id))
            .and_then(after_first_failure);
        ordered.push((
            started.unwrap_or(0),
            Run {
                kind: "github",
                commit: sha.to_owned(),
                seconds,
                result: result.to_owned(),
                started,
                after_failure_s: failure.as_ref().map(|f| f.1),
                first_failure: failure.map(|f| f.0),
            },
        ));
    }
    for (sha, record) in &raw.records {
        let kind = record_source(record);
        if kind == "github" && record_run_id(record).is_some_and(|id| ids.contains(&id)) {
            continue;
        }
        let started = time_of(record, "started");
        let seconds = started.zip(time_of(record, "finished")).map(|(s, e)| e - s);
        ordered.push((
            started.unwrap_or(0),
            Run {
                kind,
                commit: sha.clone(),
                seconds,
                result: if kind == "github" {
                    "success".to_owned()
                } else {
                    "published".to_owned()
                },
                started,
                ..Run::default()
            },
        ));
    }
    ordered.sort_by_key(|(t, _)| *t);
    out.extend(ordered.into_iter().map(|(_, r)| r));
    out
}

/// The conclusions of a `verify.yml` run that are failures.
pub const FAILED: &[&str] = &["failure", "timed_out", "startup_failure"];

/// The first gating check that failed in a record, and the seconds of the checks that ran after
/// it. The checks ran in the record's order, the macOS ones last. `None` if no gating check failed
/// (the run failed outside the checks).
pub fn after_first_failure(record: &Value) -> Option<(String, i64)> {
    let checks = record.get("checks").and_then(Value::as_array)?;
    let macos = |c: &&Value| str_of(c, "host") == "macos";
    let ordered: Vec<&Value> = checks
        .iter()
        .filter(|c| !macos(c))
        .chain(checks.iter().filter(macos))
        .collect();
    let first = ordered.iter().position(|c| {
        c.get("gating").and_then(Value::as_bool).unwrap_or(true) && str_of(c, "result") == "fail"
    })?;
    let ms: u64 = ordered
        .iter()
        .skip(first + 1)
        .filter(|c| matches!(str_of(c, "result"), "pass" | "fail"))
        .filter_map(|c| c.get("duration_ms").and_then(Value::as_u64))
        .sum();
    let name = ordered.get(first).map(|c| str_of(c, "name").to_owned())?;
    Some((name, i64::try_from(ms / 1000).unwrap_or(i64::MAX)))
}

/// The checks of a record by result.
fn final_record(record: &Value) -> Final {
    let mut f = Final {
        source: record_source(record).to_owned(),
        ..Final::default()
    };
    for c in record
        .get("checks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = str_of(c, "name").to_owned();
        match str_of(c, "result") {
            "pass" | "fail" => f.ran += 1,
            "skipped" => f.skipped.push(name),
            "reused" => f.reused.push(name),
            _ => f.not_run.push(name),
        }
    }
    f
}

/// The time a review item arrived. A review of the pull request counts even when it carries
/// [`MARKER`], as the reviewer agent posts under the maintainer's account (#287); the agent's
/// replies are conversation and inline comments, which the marker still excludes. With `agent`
/// false, only the maintainer's own items: those are the events of their active time and the
/// words that approve.
fn review_times(raw: &Raw, agent: bool) -> Vec<i64> {
    // A `COMMENTED` review without a body only holds inline comments, counted below.
    let reviews = raw
        .reviews
        .iter()
        .filter(|r| {
            let body = str_of(r, "body");
            let container = body.trim().is_empty() && str_of(r, "state") == "COMMENTED";
            !container && (agent || !body.contains(MARKER))
        })
        .filter_map(|r| time_of(r, "submitted_at"));
    let inline = raw
        .review_comments
        .iter()
        .filter(|c| !str_of(c, "body").contains(MARKER))
        .filter_map(|c| time_of(c, "created_at"));
    let conversation = raw
        .issue_comments
        .iter()
        .filter(|c| is_review_comment(c))
        .filter_map(|c| time_of(c, "created_at"));
    reviews.chain(inline).chain(conversation).collect()
}

/// Milliseconds and runs per check group, over the checks that ran in the published records.
fn check_minutes(raw: &Raw) -> BTreeMap<String, (u64, usize)> {
    let mut check_ms: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    for record in raw.records.values() {
        for c in record
            .get("checks")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if matches!(str_of(c, "result"), "pass" | "fail") {
                let ms = c.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);
                let e = check_ms
                    .entry(group(str_of(c, "name")).to_owned())
                    .or_default();
                e.0 += ms;
                e.1 += 1;
            }
        }
    }
    check_ms
}

/// The commits' dates (`fallback` when one is missing) and whether each is a merge.
fn commit_list(raw: &Raw, fallback: i64) -> Vec<Commit> {
    let date = |c: &Value, who: &str| {
        c.get("commit")
            .and_then(|c| c.get(who))
            .and_then(|a| time_of(a, "date"))
            .unwrap_or(fallback)
    };
    raw.commits
        .iter()
        .map(|c| Commit {
            authored: date(c, "author"),
            committed: date(c, "committer"),
            merge: c.get("parents").and_then(Value::as_array).map(Vec::len) > Some(1),
        })
        .collect()
}

/// The parents of the commits that are not among them.
fn outside_parents(raw: &Raw, shas: &BTreeSet<&str>) -> BTreeSet<String> {
    raw.commits
        .iter()
        .filter_map(|c| c.get("parents").and_then(Value::as_array))
        .flatten()
        .map(|p| str_of(p, "sha"))
        .filter(|p| !shas.contains(p))
        .map(str::to_owned)
        .collect()
}

/// The stages of a merged pull request, and the maintainer's events on it.
fn timeline(
    raw: &Raw,
    commits: &[Commit],
    first_commit: i64,
    opened: i64,
    merged: i64,
    head: &str,
) -> (Stages, Vec<i64>) {
    let finished = |r: &Value| time_of(r, "finished");
    let reviews = review_times(raw, true);
    let own = review_times(raw, false);
    // Inline comments are review items; a decision is given in the conversation.
    let comments: Vec<i64> = raw
        .issue_comments
        .iter()
        .filter(|c| stages::is_maintainer_comment(c, &raw.maintainer))
        .filter_map(|c| time_of(c, "created_at"))
        .collect();
    let decisions: Vec<i64> = comments.iter().copied().filter(|t| *t <= merged).collect();
    let approved = raw
        .reviews
        .iter()
        .filter(|r| str_of(r, "state") == "APPROVED" && !str_of(r, "body").contains(MARKER))
        .filter_map(|r| time_of(r, "submitted_at"))
        .min();
    let words: Vec<i64> = own.iter().chain(&decisions).copied().collect();
    let work: Vec<i64> = commits
        .iter()
        .filter(|c| !c.merge)
        .map(|c| c.authored)
        .collect();
    let stages = Stages {
        first_commit,
        opened,
        first_pass: raw.records.values().filter_map(finished).min(),
        first_review: reviews.iter().copied().min(),
        last_review: reviews.iter().copied().filter(|t| *t <= merged).max(),
        first_decision: decisions.iter().copied().min(),
        last_decision: decisions.iter().copied().max(),
        approval: stages::approval(approved, &words, &work, merged),
        final_pass: raw.records.get(head).and_then(finished),
        merged,
    };
    let mut events: Vec<i64> = own.into_iter().chain(comments).collect();
    events.push(merged);
    (stages, events)
}

/// The process-created waits of a pull request: the work after its approval (unless that was the
/// merge), the work from its first maintainer decision to the approval, and its failed and
/// cancelled runs.
fn waits_of(stages: &Stages, commits: &[Commit], runs: &[Run]) -> Waits {
    let approval = stages.approval;
    let by_merge = approval.kind == ApprovalKind::Merge;
    let after_approval = if by_merge {
        waits::Work::default()
    } else {
        waits::work_in(commits, runs, approval.at, stages.merged)
    };
    let rework = stages
        .first_decision
        .map_or_default(|d| waits::work_in(commits, runs, d, approval.at));
    Waits {
        after_approval,
        rework,
        failed: runs
            .iter()
            .filter(|r| FAILED.contains(&r.result.as_str()))
            .cloned()
            .collect(),
        cancelled: runs
            .iter()
            .filter(|r| r.result == "cancelled")
            .cloned()
            .collect(),
    }
}

/// The split of a pull request's files and of its commits other than merges between product and
/// process.
fn overhead_of(raw: &Raw) -> Overhead {
    let single: Vec<&str> = raw
        .commits
        .iter()
        .filter(|c| c.get("parents").and_then(Value::as_array).map(Vec::len) == Some(1))
        .map(|c| str_of(c, "sha"))
        .collect();
    Overhead::compute(
        raw.files.iter().map(|f| str_of(f, "filename")),
        &single,
        &raw.commit_files,
    )
}

/// Computes the metrics of one merged pull request.
pub fn compute(raw: &Raw) -> Result<Pr, String> {
    let pull = &raw.pull;
    let number = pull
        .get("number")
        .and_then(Value::as_u64)
        .ok_or("a pull request without a number")?;
    let opened = time_of(pull, "created_at").ok_or(format!("#{number}: no created_at"))?;
    let merged = time_of(pull, "merged_at").ok_or(format!("#{number}: not merged"))?;
    let branch = pull.get("head").map_or("", |h| str_of(h, "ref")).to_owned();
    let head = pull.get("head").map_or("", |h| str_of(h, "sha"));
    let shas: BTreeSet<&str> = raw.commits.iter().map(|c| str_of(c, "sha")).collect();
    let commit_time = |c: &Value, who: &str| {
        c.get("commit")
            .and_then(|c| c.get(who))
            .and_then(|a| time_of(a, "date"))
    };
    let first_commit = raw
        .commits
        .iter()
        .filter_map(|c| commit_time(c, "author"))
        .min()
        .unwrap_or(opened);
    let mut areas: BTreeMap<String, usize> = BTreeMap::new();
    for f in &raw.files {
        *areas
            .entry(area(str_of(f, "filename")).to_owned())
            .or_default() += 1;
    }
    let check_ms = check_minutes(raw);
    let statuses = raw
        .statuses
        .values()
        .flatten()
        .filter(|s| str_of(s, "context") == STATUS)
        .count();
    let first_review = review_times(raw, true).into_iter().min();
    let fix_commits = first_review.map_or(0, |first| {
        raw.commits
            .iter()
            .filter(|c| c.get("parents").and_then(Value::as_array).map(Vec::len) == Some(1))
            // The author date: a rebase keeps it, so rebased commits do not count as fixes.
            .filter(|c| commit_time(c, "author").is_some_and(|t| t > first))
            .count()
    });
    let follow_ups = candidate_references(raw)
        .into_iter()
        .filter(|n| {
            raw.issues.get(n).is_some_and(|issue| {
                issue.get("pull_request").is_none()
                    && time_of(issue, "created_at")
                        .is_some_and(|t| t >= first_commit && t <= merged + 86_400)
            })
        })
        .collect();
    let runs = runs(raw, &shas, &branch);
    let commits = commit_list(raw, opened);
    let (stages, events) = timeline(raw, &commits, first_commit, opened, merged, head);
    Ok(Pr {
        number,
        title: str_of(pull, "title").to_owned(),
        waits: waits_of(&stages, &commits, &runs),
        stages,
        events,
        overhead: overhead_of(raw),
        base: pull.get("base").map_or("", |b| str_of(b, "ref")).to_owned(),
        head: head.to_owned(),
        shas: shas.iter().map(|s| (*s).to_owned()).collect(),
        outside_parents: outside_parents(raw, &shas),
        runs,
        branch,
        opened,
        merged,
        first_commit,
        files: usize::try_from(
            pull.get("changed_files")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        )
        .unwrap_or(raw.files.len()),
        additions: pull.get("additions").and_then(Value::as_u64).unwrap_or(0),
        deletions: pull.get("deletions").and_then(Value::as_u64).unwrap_or(0),
        areas,
        commits: raw.commits.len(),
        statuses,
        check_ms,
        final_record: raw.records.get(head).map(final_record),
        merges: merges(raw),
        reviews: review_times(raw, true).len(),
        first_review,
        fix_commits,
        follow_ups,
    })
}

impl Pr {
    /// Opened to merged, in seconds.
    pub const fn open_to_merge(&self) -> i64 {
        self.merged - self.opened
    }

    /// First commit to merged, in seconds.
    pub const fn commit_to_merge(&self) -> i64 {
        self.merged - self.first_commit
    }

    /// Total wall time of its verification runs that have one, in seconds.
    pub fn verify_seconds(&self) -> i64 {
        self.runs.iter().filter_map(|r| r.seconds).sum()
    }

    /// Its runs of `kind`.
    pub fn runs_of(&self, kind: &str) -> usize {
        self.runs.iter().filter(|r| r.kind == kind).count()
    }

    /// Whether its final record took at least one check's result from another record.
    pub fn carried(&self) -> Option<bool> {
        self.final_record
            .as_ref()
            .map(|f| !f.skipped.is_empty() || !f.reused.is_empty())
    }

    /// The JSON form of its stages: each stage's time, the gaps between them, and the named
    /// intervals in raw and in the maintainer's active time.
    pub fn stages_json(&self, activity: &stages::Activity) -> Value {
        let at = |t: i64| crate::verify::utc(u64::try_from(t).unwrap_or(0));
        let s = &self.stages;
        let points: serde_json::Map<String, Value> = s
            .points()
            .iter()
            .map(|(n, t)| (n.replace(' ', "_"), json!(t.map(at))))
            .collect();
        let intervals: Vec<Value> = stages::INTERVALS
            .iter()
            .filter_map(|(from, to, label)| {
                let (a, b) = s.between(from, to)?;
                Some(json!({
                    "from": from, "to": to, "label": label,
                    "raw_s": b - a, "active_s": activity.active(a, b),
                }))
            })
            .collect();
        json!({
            "at": points,
            "approval": {"at": at(s.approval.at), "kind": s.approval.kind.name()},
            "first_decision": s.first_decision.map(at),
            "last_review": s.last_review.map(at),
            "gaps_s": s.gaps().iter().map(|(n, g)| json!({"to": n, "seconds": g}))
                .collect::<Vec<_>>(),
            "intervals": intervals,
        })
    }

    /// The JSON form, for `--format json`; active times are read from `activity`.
    pub fn to_json(&self, activity: &stages::Activity) -> Value {
        let at = |t: i64| crate::verify::utc(u64::try_from(t).unwrap_or(0));
        json!({
            "number": self.number,
            "title": self.title,
            "branch": self.branch,
            "opened": at(self.opened),
            "merged": at(self.merged),
            "first_commit": at(self.first_commit),
            "cycle": {
                "open_to_merge_s": self.open_to_merge(),
                "first_commit_to_merge_s": self.commit_to_merge(),
            },
            "size": {
                "files": self.files,
                "additions": self.additions,
                "deletions": self.deletions,
                "areas": self.areas,
                "commits": self.commits,
            },
            "verify": {
                "runs": self.runs.iter().map(|r| json!({
                    "kind": r.kind, "commit": r.commit, "seconds": r.seconds, "result": r.result,
                })).collect::<Vec<_>>(),
                "local_runs": self.runs_of("local"),
                "github_runs": self.runs_of("github"),
                "seconds": self.verify_seconds(),
                "statuses": self.statuses,
                "check_groups": self.check_ms.iter().map(|(k, (ms, n))| {
                    (k.clone(), json!({"ms": ms, "runs": n}))
                }).collect::<serde_json::Map<_, _>>(),
                "final_record": self.final_record.as_ref().map(|f| json!({
                    "source": f.source, "ran": f.ran, "skipped": f.skipped,
                    "reused": f.reused, "not_run": f.not_run,
                })),
            },
            "merges_from_main": self.merges.iter().map(|m| json!({
                "commit": m.commit, "ours": m.ours, "theirs": m.theirs, "conflicts": m.conflicts,
            })).collect::<Vec<_>>(),
            "review": {
                "items": self.reviews,
                "first_review": self.first_review.map(at),
                "first_review_after_s": self.first_review.map(|t| t - self.opened),
                "fix_commits_after_first_review": self.fix_commits,
            },
            "follow_ups": self.follow_ups,
            "overhead": self.overhead.to_json(),
            "stages": self.stages_json(activity),
            "waits": self.waits.to_json(),
        })
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A commit as `pulls/{n}/commits` lists it.
    pub fn commit(sha: &str, parents: &[&str], at: &str) -> Value {
        json!({
            "sha": sha,
            "parents": parents.iter().map(|p| json!({"sha": p})).collect::<Vec<_>>(),
            "commit": {"author": {"date": at}, "committer": {"date": at}},
        })
    }

    /// The fixture: PR #70, opened 11:57, reviewed 13:46, merged 15:13, with two merges from
    /// main (one conflicted), a GitHub run, a local record, and a follow-up issue.
    pub fn fixture() -> Raw {
        let local = json!({
            "source": {"kind": "local"},
            "started": "2026-10-21T12:00:00Z", "finished": "2026-10-21T12:10:00Z",
            "checks": [
                {"name": "clippy", "result": "pass", "duration_ms": 30_000},
                {"name": "exerciser-thumbv7em-none-eabihf", "result": "pass", "duration_ms": 10_000},
                {"name": "exerciser-armv7r-none-eabihf", "result": "pass", "duration_ms": 9_000},
            ],
        });
        let github = json!({
            "source": {"kind": "github-actions",
                       "run": "https://github.com/o/r/actions/runs/900/attempts/1"},
            "started": "2026-10-21T15:00:00Z", "finished": "2026-10-21T15:09:00Z",
            "checks": [
                {"name": "clippy", "result": "reused", "duration_ms": 0},
                {"name": "cpp-tidy", "result": "skipped", "duration_ms": 0},
                {"name": "test-macos", "result": "not-run", "duration_ms": 0},
                {"name": "exerciser-thumbv7em-none-eabihf", "result": "pass", "duration_ms": 12_000},
                {"name": "cpp-leon3", "result": "fail", "duration_ms": 1_000},
            ],
        });
        Raw {
            pull: json!({
                "number": 70, "title": "WP-0b", "created_at": "2026-10-21T11:57:07Z",
                "merged_at": "2026-10-21T15:13:22Z", "user": {"login": "me"},
                "head": {"ref": "m2/wp0b", "sha": "e"},
                "changed_files": 3, "additions": 120, "deletions": 20,
                "body": "Follows #64; Miri becomes #71. Not abc#9, not ##.",
            }),
            files: ["crates/ccsds-testkit/src/lib.rs", "docs/x.md", "Cargo.lock"]
                .iter()
                .map(|f| json!({"filename": f}))
                .collect(),
            commits: vec![
                commit("a", &["base"], "2026-10-21T11:51:49Z"),
                commit("b", &["a", "m1"], "2026-10-21T11:54:26Z"),
                // Rebased after the review: committed then, authored before.
                json!({"sha": "c", "parents": [{"sha": "b"}], "commit": {
                    "author": {"date": "2026-10-21T11:56:40Z"},
                    "committer": {"date": "2026-10-21T14:00:00Z"},
                }}),
                commit("d", &["c", "m2"], "2026-10-21T13:49:02Z"),
                commit("e", &["d"], "2026-10-21T13:54:12Z"),
            ],
            reviews: vec![
                json!({"user": {"login": "me"}, "state": "COMMENTED",
                       "submitted_at": "2026-10-21T13:46:03Z", "body": "# Review"}),
                // The container of an inline reply: not a review of its own.
                json!({"user": {"login": "me"}, "state": "COMMENTED",
                       "submitted_at": "2026-10-21T13:40:00Z", "body": ""}),
            ],
            review_comments: vec![
                json!({"user": {"login": "me"}, "created_at": "2026-10-21T13:47:00Z",
                       "body": "Inline finding"}),
                json!({"user": {"login": "me"}, "created_at": "2026-10-21T13:50:00Z",
                       "body": format!("Fixed; deferred to #72.\n\n{MARKER}")}),
            ],
            issue_comments: vec![
                json!({"user": {"login": "me"}, "created_at": "2026-10-21T13:48:00Z",
                       "body": format!("## Response to the review\n\nSee #68, #69.\n{MARKER}")}),
            ],
            runs: vec![
                json!({"id": 900, "head_branch": "m2/wp0b", "head_sha": "e", "status": "completed",
                       "conclusion": "success", "run_started_at": "2026-10-21T14:57:36Z",
                       "updated_at": "2026-10-21T15:12:53Z"}),
                json!({"id": 899, "head_branch": "m2/wp0b", "head_sha": "d", "status": "completed",
                       "conclusion": "cancelled", "run_started_at": "2026-10-21T13:50:00Z",
                       "updated_at": "2026-10-21T13:54:00Z"}),
                // Another branch, or a commit not in the PR: not counted.
                json!({"id": 1, "head_branch": "other", "head_sha": "e", "status": "completed"}),
                json!({"id": 2, "head_branch": "m2/wp0b", "head_sha": "zz", "status": "completed"}),
            ],
            records: BTreeMap::from([("c".to_owned(), local), ("e".to_owned(), github)]),
            statuses: BTreeMap::from([(
                "e".to_owned(),
                vec![
                    json!({"context": "metal-ccsds/verify", "state": "success"}),
                    json!({"context": "other", "state": "success"}),
                ],
            )]),
            issues: BTreeMap::from([
                (
                    64,
                    json!({"created_at": "2026-10-21T10:00:00Z", "pull_request": {}}),
                ),
                (
                    68,
                    json!({"created_at": "2026-10-21T12:00:00Z", "pull_request": {}}),
                ),
                (69, json!({"created_at": "2026-10-20T12:00:00Z"})),
                (71, json!({"created_at": "2026-10-21T13:16:32Z"})),
                (72, json!({"created_at": "2026-10-21T15:20:00Z"})),
            ]),
            conflicts: BTreeMap::from([("d".to_owned(), vec!["docs/plan.md".to_owned()])]),
            maintainer: "me".to_owned(),
            ..Raw::default()
        }
    }

    /// The fixture with a maintainer decision (a comment at 13:52, recorded by commit e at
    /// 13:54:12) and a failed run of c whose record names its first gating failure.
    pub fn decided() -> Raw {
        let mut raw = fixture();
        raw.issue_comments.push(json!({
            "user": {"login": "me"}, "created_at": "2026-10-21T13:52:00Z",
            "body": "agree with the recommendations",
        }));
        raw.issue_comments.push(json!({
            "user": {"login": "me"}, "created_at": "2026-10-21T13:54:12Z",
            "body": "and keep the rest as it is",
        }));
        raw.runs.push(json!({
            "id": 898, "head_branch": "m2/wp0b", "head_sha": "c", "status": "completed",
            "conclusion": "failure", "run_started_at": "2026-10-21T12:20:00Z",
            "updated_at": "2026-10-21T12:40:00Z",
        }));
        raw.run_records.insert(
            898,
            json!({"checks": [
                {"name": "fmt", "host": "container", "gating": true, "result": "pass",
                 "duration_ms": 1_000},
                // A macOS check runs after the container's, whatever its place in the record.
                {"name": "test-macos", "host": "macos", "gating": true, "result": "pass",
                 "duration_ms": 60_000},
                {"name": "header", "host": "container", "gating": true, "result": "fail",
                 "duration_ms": 300},
                {"name": "clippy", "host": "container", "gating": true, "result": "pass",
                 "duration_ms": 120_000},
                {"name": "kani", "host": "container", "gating": false, "result": "fail",
                 "duration_ms": 5_000},
                {"name": "spec", "host": "container", "gating": true, "result": "not-run",
                 "duration_ms": 0},
            ]}),
        );
        raw
    }

    // req: VER-063
    #[test]
    fn references_are_word_start_numbers() {
        assert_eq!(
            references("#1, (#22) and #3. Not a#4, ##5, #6x, #, or #7_; #1 again; end #8"),
            [1, 22, 3, 8]
        );
        assert_eq!(references(""), Vec::<u64>::new());
    }

    // req: VER-063
    #[test]
    fn groups_and_areas() {
        assert_eq!(group("exerciser-thumbv7em-none-eabihf"), "exerciser");
        assert_eq!(group("cpp-bare-metal-rv32imac-gcc"), "cpp-bare-metal");
        assert_eq!(group("cpp-tidy"), "cpp-tidy");
        assert_eq!(group("no-std-armv7r-none-eabihf"), "no-std");
        assert_eq!(area("crates/ccsds-core/src/lib.rs"), "crates");
        assert_eq!(area(".github/workflows/nightly.yml"), ".github");
        assert_eq!(area("docs"), "other");
        assert_eq!(area("README.md"), "other");
    }

    // req: VER-063
    #[test]
    fn review_comments_are_told_from_replies() {
        let c = |body: &str| json!({"body": body});
        assert!(is_review_comment(&c("## PR Review: C0 WP-3\n\nFindings")));
        assert!(is_review_comment(&c("# Comprehensive Review of PR #66")));
        assert!(!is_review_comment(&c("## Response to the review\n")));
        assert!(!is_review_comment(&c("Thanks for the review. I rebased.")));
        assert!(!is_review_comment(&c(&format!("## Code review\n{MARKER}"))));
        assert!(!is_review_comment(&c(
            "## Code review\n🤖 Generated with Gemini"
        )));
        assert!(!is_review_comment(&c(
            "## Code review\n🤖 Generated with [Claude Code](https://claude.com/claude-code)"
        )));
    }

    fn assert_verify_metrics(pr: &Pr) {
        // Verify: two workflow runs (the record of run 900 is not counted again) and one local
        // record, oldest first.
        let kinds: Vec<(&str, &str, Option<i64>)> = pr
            .runs
            .iter()
            .map(|r| (r.kind, r.commit.as_str(), r.seconds))
            .collect();
        assert_eq!(
            kinds,
            [
                ("local", "c", Some(600)),
                ("github", "d", Some(240)),
                ("github", "e", Some(15 * 60 + 17))
            ]
        );
        assert_eq!((pr.runs_of("local"), pr.runs_of("github")), (1, 2));
        assert_eq!(pr.verify_seconds(), 600 + 240 + 917);
        assert_eq!(pr.statuses, 1);
        assert_eq!(pr.check_ms["exerciser"], (31_000, 3));
        assert_eq!(pr.check_ms["clippy"], (30_000, 1));
        assert_eq!(pr.check_ms["cpp-leon3"], (1_000, 1));
        let f = pr.final_record.clone().unwrap();
        assert_eq!(f.source, "github");
        assert_eq!(f.ran, 2);
        assert_eq!(f.skipped, ["cpp-tidy"]);
        assert_eq!(f.reused, ["clippy"]);
        assert_eq!(f.not_run, ["test-macos"]);
        assert_eq!(pr.carried(), Some(true));
    }

    fn assert_merges_review_and_json(pr: &Pr) {
        // Merges from main: b (clean) and d (conflicted in docs/plan.md).
        assert_eq!(pr.merges.len(), 2);
        assert_eq!(
            (pr.merges[0].ours.as_str(), pr.merges[0].theirs.as_str()),
            ("a", "m1")
        );
        assert_eq!(pr.merges[0].conflicts, Vec::<String>::new());
        assert_eq!(pr.merges[1].conflicts, ["docs/plan.md"]);
        // Review: the review and the inline finding, not the agent's replies; the first at
        // 13:46:03 (not the empty review container), followed by one commit that is not a merge
        // and was authored after it (e; c was only rebased after it).
        assert_eq!(pr.reviews, 2);
        assert_eq!(pr.first_review, time::parse("2026-10-21T13:46:03Z"));
        assert_eq!(pr.fix_commits, 1);
        // Follow-ups: issues opened from the first commit to a day after the merge (#71, #72),
        // not pull requests (#64, #68) or older issues (#69).
        assert_eq!(pr.follow_ups, [71, 72]);
        assert_eq!(
            candidate_references(&fixture()),
            BTreeSet::from([64, 68, 69, 71, 72])
        );
        let j = pr.to_json(&stages::Activity::default());
        assert_eq!(j["cycle"]["open_to_merge_s"], 11_775);
        assert_eq!(j["verify"]["github_runs"], 2);
        assert_eq!(j["merges_from_main"][1]["conflicts"][0], "docs/plan.md");
        assert_eq!(j["review"]["first_review_after_s"], 6_536);
    }

    // req: VER-063
    #[test]
    fn computes_cycle_size_verify_merges_review_and_follow_ups() {
        let pr = compute(&fixture()).unwrap();
        assert_eq!(pr.number, 70);
        // Cycle: 11:57:07 -> 15:13:22, and the first commit 11:51:49 -> 15:13:22.
        assert_eq!(pr.open_to_merge(), 3 * 3600 + 16 * 60 + 15);
        assert_eq!(pr.commit_to_merge(), 3 * 3600 + 21 * 60 + 33);
        // Size.
        assert_eq!(
            (pr.files, pr.additions, pr.deletions, pr.commits),
            (3, 120, 20, 5)
        );
        assert_eq!(
            pr.areas,
            BTreeMap::from([
                ("crates".to_owned(), 1),
                ("docs".to_owned(), 1),
                ("other".to_owned(), 1)
            ])
        );
        assert_verify_metrics(&pr);
        assert_merges_review_and_json(&pr);
    }

    fn assert_waits_and_json(pr: &Pr) {
        // After it: the run of e (14:57:36, 15 min 17 s), no merge, no commit.
        let w = &pr.waits;
        assert_eq!(
            w.after_approval,
            waits::Work {
                commits: 0,
                merges: 0,
                runs: 1,
                verify_s: 917
            }
        );
        // From the decision to the approval: commit e.
        assert_eq!(
            (w.rework.commits, w.rework.merges, w.rework.runs),
            (1, 0, 0)
        );
        // The failed run of c: header failed first; clippy, kani, and test-macos ran after it.
        assert_eq!(w.failed.len(), 1);
        assert_eq!(w.failed[0].first_failure.as_deref(), Some("header"));
        assert_eq!(w.failed[0].after_failure_s, Some(185));
        assert_eq!(w.failed[0].seconds, Some(1_200));
        assert_eq!(w.cancelled.len(), 1);
        assert_eq!(w.cancelled_s(), 240);
        // Maintainer events: the two reviews, the two comments, the merge.
        assert_eq!(pr.events.len(), 5);
        // Dependencies are read from the commits and their outside parents.
        assert_eq!(pr.head, "e");
        assert_eq!(
            pr.outside_parents,
            BTreeSet::from(["base", "m1", "m2"].map(str::to_owned))
        );
        // The JSON: stages and intervals, raw and active.
        let act = stages::Activity::new(&pr.events, stages::ACTIVE_WINDOW);
        let j = pr.to_json(&act);
        assert_eq!(j["stages"]["approval"]["kind"], "last word");
        assert_eq!(j["stages"]["at"]["first_pass"], "2026-10-21T12:10:00Z");
        let wait = &j["stages"]["intervals"][2];
        assert_eq!(wait["label"], "waiting for the first review");
        assert_eq!(wait["raw_s"], 6_536);
        // Opened 11:57:07, reviewed 13:46:03: active only from 13:16:03, 30 min before it.
        assert_eq!(wait["active_s"], 1_800);
        assert_eq!(j["waits"]["failed_runs"][0]["after_failure_s"], 185);
        assert_eq!(j["waits"]["after_approval"]["runs"], 1);
        // No gating failure, or no checks: nothing to say.
        assert_eq!(after_first_failure(&json!({"checks": []})), None);
        assert_eq!(after_first_failure(&json!({})), None);
    }

    // req: VER-063
    #[test]
    fn stages_approval_and_waits() {
        let t = |s: &str| time::parse(s).unwrap();
        let pr = compute(&decided()).unwrap();
        let s = &pr.stages;
        assert_eq!(s.first_commit, t("2026-10-21T11:51:49Z"));
        assert_eq!(s.opened, t("2026-10-21T11:57:07Z"));
        // The local record of c finished first; the GitHub record of the head e last.
        assert_eq!(s.first_pass, Some(t("2026-10-21T12:10:00Z")));
        assert_eq!(s.final_pass, Some(t("2026-10-21T15:09:00Z")));
        // Reviews: the review and the inline finding.
        assert_eq!(s.first_review, Some(t("2026-10-21T13:46:03Z")));
        assert_eq!(s.last_review, Some(t("2026-10-21T13:47:00Z")));
        // Decisions: the maintainer's comments (not the agent's reply or the inline finding).
        assert_eq!(s.first_decision, Some(t("2026-10-21T13:52:00Z")));
        assert_eq!(s.last_decision, Some(t("2026-10-21T13:54:12Z")));
        // No commit was authored after the last decision: it is the approval.
        assert_eq!(
            (s.approval.at, s.approval.kind),
            (t("2026-10-21T13:54:12Z"), ApprovalKind::LastWord)
        );
        assert_waits_and_json(&pr);
    }

    // req: VER-063
    #[test]
    fn approval_by_merge_when_work_followed_the_last_word() {
        let mut raw = decided();
        // A fix authored after the decision was recorded.
        raw.commits
            .push(commit("f", &["e"], "2026-10-21T14:30:00Z"));
        raw.pull["head"]["sha"] = json!("f");
        let pr = compute(&raw).unwrap();
        assert_eq!(pr.stages.approval.kind, ApprovalKind::Merge);
        assert_eq!(pr.stages.approval.at, pr.merged);
        assert_eq!(pr.stages.final_pass, None);
        // Nothing after an approval by merge; the rework runs to the merge.
        assert!(pr.waits.after_approval.is_empty());
        assert_eq!((pr.waits.rework.commits, pr.waits.rework.runs), (2, 1));
        // An APPROVED review is the approval.
        raw.reviews
            .push(json!({"user": {"login": "you"}, "state": "APPROVED",
            "submitted_at": "2026-10-21T14:40:00Z", "body": ""}));
        let pr = compute(&raw).unwrap();
        assert_eq!(pr.stages.approval.kind, ApprovalKind::Review);
        assert_eq!(pr.waits.after_approval.runs, 1);
    }

    // req: VER-063
    #[test]
    fn an_agent_review_counts_and_its_reply_does_not() {
        // The reviewer agent posts a review under the maintainer's account, ending in the
        // marker (#287); the implementer answers in a conversation comment naming the head.
        let with_review = |at: &str| {
            let mut raw = fixture();
            raw.review_comments.clear();
            raw.reviews = vec![json!({"user": {"login": "me"}, "state": "COMMENTED",
                "submitted_at": at,
                "body": format!("Independent review of head e.\n\n{MARKER}")})];
            raw.issue_comments = vec![json!({"user": {"login": "me"},
                "created_at": "2026-10-21T14:05:00Z",
                "body": format!("Fix round, head e1234567\n\n{MARKER}")})];
            compute(&raw).unwrap()
        };
        // Reviewed before commit e (13:54:12): counted, and e is a fix.
        let pr = with_review("2026-10-21T13:46:03Z");
        assert_eq!(pr.reviews, 1);
        assert_eq!(pr.first_review, time::parse("2026-10-21T13:46:03Z"));
        assert_eq!(pr.fix_commits, 1);
        assert_eq!(pr.stages.first_review, pr.first_review);
        // Reviewed after all the work: were the agent's review the maintainer's last word, the
        // approval would be that word. It is the merge, and the review is no maintainer event.
        let pr = with_review("2026-10-21T14:00:00Z");
        assert_eq!((pr.reviews, pr.fix_commits), (1, 0));
        assert_eq!(pr.stages.approval.kind, ApprovalKind::Merge);
        let at = time::parse("2026-10-21T14:00:00Z").unwrap();
        assert!(!pr.events.contains(&at));
    }

    // req: VER-063
    #[test]
    fn an_unmerged_or_unreviewed_pull_request() {
        let mut raw = fixture();
        raw.pull["merged_at"] = Value::Null;
        assert_eq!(compute(&raw).unwrap_err(), "#70: not merged");
        let mut raw = fixture();
        raw.reviews.clear();
        raw.review_comments.clear();
        raw.records.clear();
        let pr = compute(&raw).unwrap();
        assert_eq!((pr.reviews, pr.first_review, pr.fix_commits), (0, None, 0));
        assert_eq!(pr.final_record, None);
        assert_eq!(pr.carried(), None);
    }
}
