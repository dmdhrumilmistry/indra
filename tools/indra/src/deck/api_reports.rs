//! `/api/reports/*`: the API of the Reports page (`ui/pages/reports.js`).
//!
//! One place for every report the skills write under a target: what kind it
//! is, which skill and `output-check` block wrote it, its result line and a
//! normalised verdict, and whether it passes its skill's rules.
//!
//! | Endpoint | Role | Answer |
//! |---|---|---|
//! | `GET /api/reports?h=&target=` | Viewer | every report, newest first, at most [`LIST_MAX`] |
//! | `GET /api/reports/file?h=&target=&path=` | Viewer | one report's text, its side files, its failing rules |
//! | `GET /api/reports/side?h=&target=&path=` | Viewer | one side file (`.json`, `.iocs.txt`, `reply.md`, ...) as text |
//!
//! What a report is comes from one table, [`KINDS`]: a folder and file
//! pattern, the skill and block that write it (taken from each skill's
//! Contract), and the prefix of its result line. A unit test reads the
//! skills in `plugins/indra/skills` and fails when the table names a skill,
//! block, folder or result prefix that is not there any more.
//!
//! Checking stays cheap: the list reads at most [`HEAD_CAP`] bytes of each
//! report and keeps what it found (title, result, verdict, check) in memory,
//! keyed by the file's path, size and modification time and by the stamp of
//! the skill's SKILL.md; the compiled rules are kept the same way. A report
//! is read again only when it or its skill changed. Larger reports are
//! listed with the check "too large" and checked in full when opened.
//!
//! Paths from the browser are resolved with `api_util::confined*` inside the
//! report folders only, then must name a report (or a side file of one)
//! after symlinks are resolved; working files (names starting with a dot,
//! `LOG.md`, inbox folders, JSON working files) are never listed or served.
//! Review-run reports (`.security-harness/run-*/reports/`) belong to the
//! Runs page and are not listed here.

use crate::deck::api_checks;
use crate::deck::api_util::{self, forbidden, ApiResult, App, TargetQ};
use crate::skills_check::{self, Rule};
use axum::extract::{Query, Request, State};
use axum::routing::get;
use axum::{Json, Router};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

/// The most reports one list answers (the newest).
pub const LIST_MAX: usize = 500;
/// What the list reads of one report to find its title, result and check.
pub const HEAD_CAP: u64 = 512 << 10;
/// The most read of one side file.
pub const SIDE_CAP: u64 = 2 << 20;
/// Cached report summaries before the cache starts over.
const CACHE_MAX: usize = 20_000;

/// This page's routes, merged into the console's router behind its guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/reports/ping", get(ping))
        .route("/api/reports", get(list))
        .route("/api/reports/file", get(file))
        .route("/api/reports/side", get(side))
}

/// `GET /api/reports/ping`: the page and its API are wired.
async fn ping(req: Request) -> Json<Value> {
    api_util::ping("reports", &req)
}

// ---- the kind table -----------------------------------------------------------------------

/// Where a kind of report lives, relative to the target.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Pat {
    /// `<dir>/<name><suffix>` directly in the folder.
    Flat(&'static str, &'static str),
    /// `<dir>/<one folder>/<file>`.
    Named(&'static str, &'static str),
}

impl Pat {
    fn dir(&self) -> &'static str {
        match self {
            Pat::Flat(d, _) | Pat::Named(d, _) => d,
        }
    }
    fn shown(&self) -> String {
        match self {
            Pat::Flat(d, s) => format!("{}/*{}", d, s),
            Pat::Named(d, f) => format!("{}/*/{}", d, f),
        }
    }
    fn matches(&self, rel: &str) -> bool {
        let Some(rest) = rel
            .strip_prefix(self.dir())
            .and_then(|r| r.strip_prefix('/'))
        else {
            return false;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        match self {
            Pat::Flat(_, suf) => {
                parts.len() == 1 && parts[0].ends_with(suf) && parts[0].len() > suf.len()
            }
            Pat::Named(_, f) => parts.len() == 2 && parts[1] == *f,
        }
    }
}

/// How a result line becomes a verdict word and a tone.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Norm {
    /// `phishing`/`malicious` bad, `suspicious` warn, `benign` ok.
    Verdict,
    /// `confirmed` bad, `inconclusive`/`gap` warn, `benign` ok.
    Hunt,
    /// `N to fix now, M to schedule, K not affected, U unknown`.
    Deps,
    /// `Affected: yes|no|unknown in ...` per target and `Exploited here:`.
    Affected,
    /// `valid` bad, `needs-info` warn, `duplicate` neutral, `invalid` ok.
    Assessment,
    /// `Gaps: 0` ok, more warn.
    Gaps,
    /// `N exploitable, M needs-test, K blocked`: exploitable bad, needs-test warn.
    Redteam,
    /// An incident's `Severity:`.
    Severity,
    /// `- Wanted: W. Covered: C. Parent only: P. Missing: M.`
    Coverage,
    /// `Detected d, late l, missed m, not run n`.
    Purple,
    /// `Not fixed: none` ok, anything else warn.
    Fix,
    /// The `verdict <word>` of an autopilot run's `Result:` line.
    Autopilot,
    /// No verdict; the result line (if any) is shown as it is.
    Plain,
}

/// One kind of report.
#[derive(Debug)]
pub(crate) struct KindDef {
    /// A short id for filters and links.
    pub id: &'static str,
    /// A short human name.
    pub name: &'static str,
    pub pat: Pat,
    /// The skill whose Contract names this file.
    pub skill: &'static str,
    /// Its `output-check` block (`""` the unnamed one); `None`: the skill
    /// declares no rules for this file.
    pub block: Option<&'static str>,
    /// Prefixes of the result line(s), at the start of a line.
    pub result: &'static [&'static str],
    pub norm: Norm,
}

/// Every kind of report the skills write, from their Contract blocks.
pub(crate) const KINDS: &[KindDef] = &[
    KindDef {
        id: "triage",
        name: "Log triage",
        pat: Pat::Flat("triage", ".md"),
        skill: "sh-log-triage",
        block: Some(""),
        result: &["Overall verdict:"],
        norm: Norm::Verdict,
    },
    KindDef {
        id: "hunt",
        name: "Threat hunt",
        pat: Pat::Flat("hunts", ".md"),
        skill: "sh-threat-hunt",
        block: Some(""),
        result: &["Result:"],
        norm: Norm::Hunt,
    },
    KindDef {
        id: "incident",
        name: "Incident report",
        pat: Pat::Named("incidents", "report.md"),
        skill: "sh-incident-response",
        block: Some("report"),
        result: &["Severity:", "Status:"],
        norm: Norm::Severity,
    },
    KindDef {
        id: "timeline",
        name: "Incident timeline",
        pat: Pat::Named("incidents", "timeline.md"),
        skill: "sh-incident-response",
        block: Some("timeline"),
        result: &[],
        norm: Norm::Plain,
    },
    KindDef {
        id: "playbook",
        name: "Playbook",
        pat: Pat::Flat("playbooks", ".md"),
        skill: "sh-incident-response",
        block: Some("playbook"),
        result: &[],
        norm: Norm::Plain,
    },
    KindDef {
        id: "hardening",
        name: "Hardening plan",
        pat: Pat::Flat("hardening", ".md"),
        skill: "sh-hardening",
        block: Some(""),
        result: &[],
        norm: Norm::Plain,
    },
    KindDef {
        id: "fix",
        name: "Fix record",
        pat: Pat::Flat("fixes", ".md"),
        skill: "sh-fix",
        block: Some(""),
        result: &["Closes:", "Not fixed:"],
        norm: Norm::Fix,
    },
    KindDef {
        id: "purple-plan",
        name: "Purple team plan",
        pat: Pat::Named("purple", "plan.md"),
        skill: "sh-purple-team",
        block: Some("plan"),
        result: &["Approved by:"],
        norm: Norm::Plain,
    },
    KindDef {
        id: "purple-results",
        name: "Purple team results",
        pat: Pat::Named("purple", "results.md"),
        skill: "sh-purple-team",
        block: Some("results"),
        result: &["Engagement:"],
        norm: Norm::Purple,
    },
    KindDef {
        id: "coverage",
        name: "Detection coverage",
        pat: Pat::Flat("detections/coverage", ".md"),
        skill: "sh-detection-coverage",
        block: Some(""),
        result: &["- Wanted:"],
        norm: Norm::Coverage,
    },
    KindDef {
        id: "deps",
        name: "Dependency audit",
        pat: Pat::Flat("dependencies", ".md"),
        skill: "sh-dependency-audit",
        block: Some(""),
        result: &["Result:"],
        norm: Norm::Deps,
    },
    KindDef {
        id: "cve",
        name: "CVE response",
        pat: Pat::Named("advisories", "response.md"),
        skill: "sh-cve-response",
        block: Some(""),
        result: &["Affected:", "Exploited here:"],
        norm: Norm::Affected,
    },
    KindDef {
        id: "advisory",
        name: "Security advisory",
        pat: Pat::Named("advisories", "advisory.md"),
        skill: "sh-disclosure",
        block: Some("advisory"),
        result: &["Finding:"],
        norm: Norm::Plain,
    },
    KindDef {
        id: "phishing",
        name: "Phishing triage",
        pat: Pat::Flat("phishing", ".md"),
        skill: "sh-phishing-triage",
        block: Some(""),
        result: &["Overall verdict:"],
        norm: Norm::Verdict,
    },
    KindDef {
        id: "disclosure",
        name: "Disclosure assessment",
        pat: Pat::Named("disclosures", "assessment.md"),
        skill: "sh-disclosure",
        block: Some("assessment"),
        result: &["Assessment:"],
        norm: Norm::Assessment,
    },
    KindDef {
        id: "reply",
        name: "Disclosure reply draft",
        pat: Pat::Named("disclosures", "reply.md"),
        skill: "sh-disclosure",
        block: Some("reply"),
        result: &[],
        norm: Norm::Plain,
    },
    KindDef {
        id: "authz",
        name: "Access-control matrix",
        pat: Pat::Flat("authz", ".md"),
        skill: "sh-authz-matrix",
        block: Some(""),
        result: &["Gaps:"],
        norm: Norm::Gaps,
    },
    KindDef {
        id: "redteam",
        name: "Agent red team",
        pat: Pat::Flat("redteam", ".md"),
        skill: "sh-agent-redteam",
        block: Some(""),
        result: &["Result:", "Run:"],
        norm: Norm::Redteam,
    },
    KindDef {
        id: "autopilot",
        name: "Autopilot report",
        pat: Pat::Named("autopilot", "REPORT.md"),
        skill: "sh-autopilot",
        block: None,
        result: &["Result:"],
        norm: Norm::Autopilot,
    },
    KindDef {
        id: "handover",
        name: "Shift handover",
        pat: Pat::Named("autopilot", "HANDOVER.md"),
        skill: "sh-autopilot",
        block: None,
        result: &[],
        norm: Norm::Plain,
    },
];

/// The folders the list walks (each kind's folder, once).
fn walk_roots() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for k in KINDS {
        if !v.contains(&k.pat.dir()) {
            v.push(k.pat.dir());
        }
    }
    v
}

/// The top folders a browser path may name.
fn top_folders() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for k in KINDS {
        let t = k.pat.dir().split('/').next().unwrap_or("");
        if !v.contains(&t) {
            v.push(t);
        }
    }
    v
}

/// The kind of the report at `rel` (relative to the target, `/` separated),
/// or `None` for anything that is not a report: a working file or folder (a
/// name starting with `.`), `LOG.md`, a file not in a kind's pattern.
pub(crate) fn kind_of(rel: &str) -> Option<&'static KindDef> {
    if rel.split('/').any(|p| p.is_empty() || p.starts_with('.')) {
        return None;
    }
    let name = rel.rsplit('/').next().unwrap_or("");
    if name == "LOG.md" || !name.ends_with(".md") {
        return None;
    }
    KINDS.iter().find(|k| k.pat.matches(rel))
}

/// The side files a report may have next to it, as paths relative to the
/// target (whether they exist is checked by the caller).
fn side_candidates(rel: &str, k: &KindDef) -> Vec<String> {
    let stem = rel.strip_suffix(".md").unwrap_or(rel);
    let folder = rel.rsplit_once('/').map(|x| x.0).unwrap_or("");
    match k.id {
        // `<date>-audit.json`, `<date>-matrix.json`: the same findings as data.
        "deps" | "authz" => vec![format!("{}.json", stem)],
        "redteam" => vec![format!("{}.json", stem), format!("{}.cases.jsonl", stem)],
        "phishing" => vec![format!("{}.iocs.txt", stem)],
        "coverage" => stem
            .strip_suffix("-coverage")
            .map(|s| vec![format!("{}-layer.json", s)])
            .unwrap_or_default(),
        "disclosure" => vec![format!("{}/reply.md", folder)],
        "incident" => vec![
            format!("{}/iocs.txt", folder),
            format!("{}/notes.txt", folder),
        ],
        _ => vec![],
    }
}

/// A path relative to the target as a path on this machine.
fn abs(dir: &Path, rel: &str) -> PathBuf {
    let mut p = dir.to_path_buf();
    for x in rel.split('/') {
        p.push(x);
    }
    p
}

/// The side files of a report that exist as plain files (never symlinks).
fn sides_of(dir: &Path, rel: &str, k: &KindDef) -> Vec<String> {
    side_candidates(rel, k)
        .into_iter()
        .filter(|s| {
            std::fs::symlink_metadata(abs(dir, s))
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
        })
        .collect()
}

/// The report a side file belongs to, when `rel` is one.
fn owner_of_side(rel: &str) -> Option<String> {
    let (folder, name) = rel.rsplit_once('/')?;
    let mut owners = Vec::new();
    if let Some(b) = rel.strip_suffix(".iocs.txt") {
        owners.push(format!("{}.md", b));
    }
    if let Some(b) = rel.strip_suffix("-layer.json") {
        owners.push(format!("{}-coverage.md", b));
    }
    if let Some(b) = rel.strip_suffix(".json") {
        owners.push(format!("{}.md", b));
    }
    if let Some(b) = rel.strip_suffix(".cases.jsonl") {
        owners.push(format!("{}.md", b));
    }
    match name {
        "reply.md" => owners.push(format!("{}/assessment.md", folder)),
        "iocs.txt" | "notes.txt" => owners.push(format!("{}/report.md", folder)),
        _ => {}
    }
    owners.into_iter().find(|o| {
        kind_of(o)
            .map(|k| side_candidates(o, k).iter().any(|c| c == rel))
            .unwrap_or(false)
    })
}

// ---- reading a report ----------------------------------------------------------------------

/// The first `# ` heading.
fn title_of(text: &str) -> Option<String> {
    text.lines()
        .map(|l| l.trim_end())
        .find_map(|l| l.strip_prefix("# "))
        .map(|t| clip(t.trim(), 200))
        .filter(|t| !t.is_empty())
}

fn clip(s: &str, n: usize) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    if s.chars().count() <= n {
        return s;
    }
    let mut out: String = s.chars().take(n).collect();
    out.push_str("...");
    out
}

/// The result lines of a report: for each prefix of its kind the last line
/// that starts with it (every one for `Affected:`, one per target).
fn result_lines(k: &KindDef, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pre in k.result {
        let hits: Vec<&str> = text
            .lines()
            .map(|l| l.trim_end())
            .filter(|l| l.starts_with(pre))
            .collect();
        if *pre == "Affected:" {
            out.extend(hits.iter().take(8).map(|l| clip(l, 240)));
        } else if let Some(l) = hits.last() {
            out.push(clip(l, 240));
        }
    }
    out
}

/// The value after a prefix on the last line that has it.
fn value<'a>(lines: &'a [String], pre: &str) -> Option<&'a str> {
    lines
        .iter()
        .rev()
        .find_map(|l| l.strip_prefix(pre))
        .map(str::trim)
}

/// The first word of a value, lower case, without trailing punctuation.
fn first_word(v: &str) -> String {
    v.split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(|c: char| !c.is_alphanumeric() && c != '-')
        .to_ascii_lowercase()
}

static NUMS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d+) to fix now, (\d+) to schedule, (\d+) not affected, (\d+) unknown")
        .expect("regex")
});
static MISSING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Missing: (\d+)").expect("regex"));
static PURPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Detected (\d+), late (\d+), missed (\d+), not run (\d+)").expect("regex")
});
static AP_VERDICT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"verdict ([a-z-]+)").expect("regex"));

fn word_tone(w: &str) -> &'static str {
    match w {
        "phishing" | "malicious" | "confirmed" => "bad",
        "suspicious" | "inconclusive" | "gap" => "warn",
        "benign" => "ok",
        _ => "neutral",
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", n, if n == 1 { one } else { many })
}

/// The normalised verdict of a report: a word and a tone (`bad`, `warn`,
/// `ok`, `neutral`), or `None` when its kind has none or the line is missing.
pub(crate) fn verdict(k: &KindDef, lines: &[String], text: &str) -> Option<(String, &'static str)> {
    let v = |p: &str| value(lines, p);
    let out = match k.norm {
        Norm::Plain => return None,
        Norm::Verdict | Norm::Hunt => {
            let w = first_word(v(k.result[0])?);
            let t = word_tone(&w);
            (w, t)
        }
        Norm::Deps => {
            let c = NUMS.captures(v("Result:")?)?;
            let n = |i: usize| c[i].parse::<u64>().unwrap_or(0);
            if n(1) > 0 {
                (format!("{} to fix now", n(1)), "bad")
            } else if n(2) > 0 {
                (format!("{} to schedule", n(2)), "warn")
            } else if n(4) > 0 {
                (format!("{} unknown", n(4)), "warn")
            } else {
                ("nothing to fix".to_string(), "ok")
            }
        }
        Norm::Affected => {
            let words: Vec<String> = lines
                .iter()
                .filter_map(|l| l.strip_prefix("Affected:"))
                .map(first_word)
                .collect();
            let exploited = v("Exploited here:").map(|x| x.to_ascii_lowercase());
            if exploited.as_deref() == Some("evidence") {
                ("exploited".to_string(), "bad")
            } else if words.iter().any(|w| w == "yes") {
                ("affected".to_string(), "bad")
            } else if words.iter().any(|w| w == "unknown") {
                ("unknown".to_string(), "warn")
            } else if !words.is_empty() && words.iter().all(|w| w == "no") {
                ("not affected".to_string(), "ok")
            } else {
                return None;
            }
        }
        Norm::Assessment => {
            let w = first_word(v("Assessment:")?);
            let t = match w.as_str() {
                "valid" => "bad",
                "needs-info" => "warn",
                "invalid" => "ok",
                _ => "neutral",
            };
            (w, t)
        }
        Norm::Gaps => {
            let n: u64 = first_word(v("Gaps:")?).parse().ok()?;
            if n == 0 {
                ("no gaps".to_string(), "ok")
            } else {
                (plural(n, "gap", "gaps"), "warn")
            }
        }
        Norm::Redteam => {
            static RT: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"^(\d+) exploitable, (\d+) needs-test, (\d+) blocked").expect("regex")
            });
            let c = RT.captures(v("Result:")?)?;
            let n = |i: usize| c[i].parse::<u64>().unwrap_or(0);
            if n(1) > 0 {
                (format!("{} exploitable", n(1)), "bad")
            } else if n(2) > 0 {
                (format!("{} needs-test", n(2)), "warn")
            } else {
                ("no open paths".to_string(), "ok")
            }
        }
        Norm::Severity => {
            let w = first_word(v("Severity:")?);
            let t = match w.as_str() {
                "critical" | "high" => "bad",
                "medium" => "warn",
                "low" | "none" => "ok",
                _ => "neutral",
            };
            (w, t)
        }
        Norm::Coverage => {
            let n: u64 = MISSING.captures(v("- Wanted:")?)?[1].parse().ok()?;
            if n == 0 {
                ("all covered".to_string(), "ok")
            } else {
                (format!("{} missing", n), "warn")
            }
        }
        Norm::Purple => {
            let c = PURPLE.captures(v("Engagement:")?)?;
            let n = |i: usize| c[i].parse::<u64>().unwrap_or(0);
            if n(3) > 0 {
                (format!("{} missed", n(3)), "bad")
            } else if n(2) > 0 {
                (format!("{} late", n(2)), "warn")
            } else {
                ("all detected".to_string(), "ok")
            }
        }
        Norm::Fix => {
            let nf = v("Not fixed:")?.to_ascii_lowercase();
            if nf.starts_with("none") {
                ("fixed".to_string(), "ok")
            } else {
                ("partly fixed".to_string(), "warn")
            }
        }
        Norm::Autopilot => {
            let r = v("Result:")?;
            let failures = text.contains("complete-with-failures");
            match AP_VERDICT.captures(r).map(|c| c[1].to_string()) {
                Some(w) if word_tone(&w) != "neutral" => {
                    let t = word_tone(&w);
                    if failures && t != "bad" {
                        (format!("{}, with failures", w), "warn")
                    } else {
                        (w, t)
                    }
                }
                _ if failures => ("finished with failures".to_string(), "warn"),
                _ if r.contains("nothing to report") => ("nothing to report".to_string(), "ok"),
                _ => ("finished".to_string(), "neutral"),
            }
        }
    };
    Some(out)
}

/// `YYYY-MM-DD` at the start of `s` (or `YYYYMMDD-` as in autopilot run ids).
fn date_at(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let dig =
        |r: std::ops::Range<usize>| r.clone().all(|i| b.get(i).is_some_and(u8::is_ascii_digit));
    let (y, m, d) =
        if b.len() >= 10 && dig(0..4) && b[4] == b'-' && dig(5..7) && b[7] == b'-' && dig(8..10) {
            if b.get(10).is_some_and(u8::is_ascii_digit) {
                return None;
            }
            (&s[0..4], &s[5..7], &s[8..10])
        } else if b.len() >= 8 && dig(0..8) && b.get(8).is_none_or(|c| *c == b'-') {
            (&s[0..4], &s[4..6], &s[6..8])
        } else {
            return None;
        };
    let (mm, dd): (u32, u32) = (m.parse().ok()?, d.parse().ok()?);
    if !(1..=12).contains(&mm) || !(1..=31).contains(&dd) {
        return None;
    }
    Some(format!("{}-{}-{}", y, m, d))
}

/// The date of a report: from its file name, else its folder's name, else
/// its modification time (UTC). The flag says it came from a name.
fn date_of(rel: &str, modified: u64) -> (String, bool) {
    let parts: Vec<&str> = rel.split('/').collect();
    for p in parts
        .iter()
        .rev()
        .take(parts.len().saturating_sub(1).min(2))
    {
        if let Some(d) = date_at(p) {
            return (d, true);
        }
    }
    let iso = crate::mem::time::format_unix(modified);
    (iso.get(..10).unwrap_or("").to_string(), false)
}

// ---- checks ---------------------------------------------------------------------------------

/// A skill block's rules, compiled once per version of its SKILL.md.
struct Compiled {
    rules: Vec<Rule>,
    lines: Vec<(usize, String)>,
}
type Rules = Result<Arc<Compiled>, String>;

/// (SKILL.md, block) -> (its stamp, the compiled rules).
type RulesCache = HashMap<(PathBuf, String), (u128, Rules)>;
static RULES: LazyLock<Mutex<RulesCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// A file's size and modification time in nanoseconds, as one stamp; 0
/// when missing.
fn stamp(p: &Path) -> (u64, u128) {
    std::fs::metadata(p)
        .map(|m| {
            let t = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (m.len(), t)
        })
        .unwrap_or((0, 0))
}

fn skill_md(skills: &Path, skill: &str) -> PathBuf {
    skills.join(skill).join("SKILL.md")
}

/// The stamp of a skill's SKILL.md (changes when its rules may have).
fn skill_stamp(skills: Option<&Path>, skill: &str) -> u128 {
    skills
        .map(|s| {
            let (len, t) = stamp(&skill_md(s, skill));
            t ^ u128::from(len)
        })
        .unwrap_or(0)
}

fn rules_for(skills: &Path, skill: &str, block: &str) -> Rules {
    let md = skill_md(skills, skill);
    let st = skill_stamp(Some(skills), skill);
    let key = (md.clone(), block.to_string());
    let mut cache = RULES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((s, r)) = cache.get(&key) {
        if *s == st {
            return r.clone();
        }
    }
    let r = (|| {
        let text = api_util::read_text(&md, 1 << 20)
            .map_err(|_| format!("{} is not in {}", skill, skills.display()))?;
        let blocks = skills_check::parse_blocks(&text);
        let b = blocks.iter().find(|b| b.name == block).ok_or_else(|| {
            if block.is_empty() {
                format!("{} has no unnamed output-check block", skill)
            } else {
                format!("{} has no output-check block named {}", skill, block)
            }
        })?;
        let rules = skills_check::compile(b)
            .map_err(|_| format!("the output-check rules of {} do not compile", skill))?;
        Ok(Arc::new(Compiled {
            rules,
            lines: api_checks::rule_lines(b),
        }))
    })();
    cache.insert(key, (st, r.clone()));
    r
}

/// The result of a report's check.
#[derive(Clone, Debug)]
enum Check {
    /// The skill declares no rules for this file.
    NoRules,
    /// Every rule passed.
    Passed(usize),
    /// `failed` of `rules` failed; one entry per failed rule.
    Failed { rules: usize, fails: Vec<Value> },
    /// Larger than what the list reads; checked when opened.
    TooLarge,
    /// The rules could not be read (no skills folder, a broken block).
    Unavailable(String),
}

impl Check {
    fn summary(&self) -> Value {
        match self {
            Check::NoRules => json!({ "state": "no-rules" }),
            Check::Passed(n) => json!({ "state": "passed", "rules": n, "failed": 0 }),
            Check::Failed { rules, fails } => {
                json!({ "state": "failed", "rules": rules, "failed": fails.len() })
            }
            Check::TooLarge => json!({ "state": "too-large", "cap": HEAD_CAP }),
            Check::Unavailable(n) => json!({ "state": "unavailable", "note": n }),
        }
    }
    fn full(&self) -> Value {
        let mut v = self.summary();
        if let Check::Failed { fails, .. } = self {
            v["fails"] = json!(fails);
        }
        v
    }
}

fn check(skills: Option<&Path>, k: &KindDef, text: &str) -> Check {
    let Some(block) = k.block else {
        return Check::NoRules;
    };
    let Some(skills) = skills else {
        return Check::Unavailable(
            "the console does not see the plugin's skills folder (start it inside a clone of the indra repository)".into(),
        );
    };
    let c = match rules_for(skills, k.skill, block) {
        Ok(c) => c,
        Err(e) => return Check::Unavailable(e),
    };
    let mut fails = Vec::new();
    for (i, r) in c.rules.iter().enumerate() {
        let f = skills_check::apply(std::slice::from_ref(r), text);
        if let Some(msg) = f.first() {
            let (rule, arg) = api_checks::rule_parts(&r.raw);
            fails.push(json!({
                "line": c.lines.get(i).map(|x| x.0),
                "raw": r.raw, "rule": rule, "arg": arg,
                "kind": api_checks::kind_name(&r.kind),
                "message": msg,
            }));
        }
    }
    if fails.is_empty() {
        Check::Passed(c.rules.len())
    } else {
        Check::Failed {
            rules: c.rules.len(),
            fails,
        }
    }
}

/// What the page shows of one report.
#[derive(Clone, Debug)]
struct Info {
    title: Option<String>,
    result: Vec<String>,
    verdict: Option<(String, &'static str)>,
    check: Check,
}

fn analyse(skills: Option<&Path>, k: &KindDef, text: &str, cut: bool) -> Info {
    let result = result_lines(k, text);
    let verdict = verdict(k, &result, text);
    Info {
        title: title_of(text),
        verdict,
        result,
        check: if cut {
            Check::TooLarge
        } else {
            check(skills, k, text)
        },
    }
}

struct Cached {
    size: u64,
    mtime: u128,
    skill: u128,
    info: Arc<Info>,
}

/// Report summaries by path, valid while the file's size and modification
/// time and its skill's SKILL.md stay the same.
static INFO: LazyLock<Mutex<HashMap<PathBuf, Cached>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A report's summary from the cache, or read (at most [`HEAD_CAP`] bytes)
/// and kept. The flag says it was read now.
fn info_of(skills: Option<&Path>, k: &KindDef, p: &Path) -> (Arc<Info>, bool) {
    let (size, mtime) = stamp(p);
    let sk = skill_stamp(skills, k.skill);
    {
        let cache = INFO.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = cache.get(p) {
            if c.size == size && c.mtime == mtime && c.skill == sk {
                return (c.info.clone(), false);
            }
        }
    }
    let (text, cut) = api_util::read_head(p, HEAD_CAP).unwrap_or_default();
    let info = Arc::new(analyse(skills, k, &text, cut));
    let mut cache = INFO.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= CACHE_MAX {
        cache.clear();
    }
    cache.insert(
        p.to_path_buf(),
        Cached {
            size,
            mtime,
            skill: sk,
            info: info.clone(),
        },
    );
    (info, true)
}

fn verdict_json(v: &Option<(String, &'static str)>) -> Value {
    match v {
        Some((w, t)) => json!({ "word": w, "tone": t }),
        None => Value::Null,
    }
}

fn kind_json(k: &KindDef) -> Value {
    json!({
        "id": k.id, "name": k.name, "pattern": k.pat.shown(), "folder": k.pat.dir(),
        "skill": k.skill, "block": k.block, "result": k.result,
    })
}

// ---- endpoints ----------------------------------------------------------------------------------

/// `GET /api/reports?h=&target=`: every report of the target, newest first
/// (by the date in its name, then its modification time), at most
/// [`LIST_MAX`]; `cut` says the list was cut and `total` how many there are.
/// `kinds` is the table with a count per kind over all of them.
async fn list(State(app): State<Arc<App>>, Query(q): Query<TargetQ>) -> ApiResult<Json<Value>> {
    let dir = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    let sk = api_checks::skills_dir(&app);
    api_util::blocking(move || list_value(&dir, sk.as_deref()).map(Json)).await
}

fn list_value(dir: &Path, skills: Option<&Path>) -> ApiResult<Value> {
    let mut all = Vec::new();
    let mut cut = false;
    let mut skipped = Vec::new();
    for root in walk_roots() {
        match api_util::walk(dir, root, |rel| kind_of(rel).is_some(), api_util::WALK_CAP) {
            Ok((l, c)) => {
                cut |= c;
                all.extend(l);
            }
            // A folder that is a symlink out of the target, or not a folder.
            Err(e) => skipped.push(json!({ "folder": root, "why": e.1 })),
        }
    }
    let mut rows: Vec<(String, bool, api_util::Entry)> = all
        .into_iter()
        .map(|e| {
            let (d, named) = date_of(&e.rel, e.modified);
            (d, named, e)
        })
        .collect();
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.2.modified.cmp(&a.2.modified))
            .then(a.2.rel.cmp(&b.2.rel))
    });
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for r in &rows {
        if let Some(k) = kind_of(&r.2.rel) {
            *counts.entry(k.id).or_default() += 1;
        }
    }
    let total = rows.len();
    if rows.len() > LIST_MAX {
        rows.truncate(LIST_MAX);
        cut = true;
    }
    let mut read = 0;
    let reports: Vec<Value> = rows
        .iter()
        .filter_map(|(date, named, e)| {
            let k = kind_of(&e.rel)?;
            let (info, fresh) = info_of(skills, k, &abs(dir, &e.rel));
            read += usize::from(fresh);
            Some(json!({
                "path": e.rel,
                "kind": k.id,
                "kind_name": k.name,
                "skill": k.skill,
                "block": k.block,
                "title": info.title,
                "date": date,
                "date_from": if *named { "name" } else { "modified" },
                "modified": e.modified,
                "size": e.size,
                "result": info.result,
                "verdict": verdict_json(&info.verdict),
                "check": info.check.summary(),
                "side": sides_of(dir, &e.rel, k),
            }))
        })
        .collect();
    let kinds: Vec<Value> = KINDS
        .iter()
        .map(|k| {
            let mut v = kind_json(k);
            v["count"] = json!(counts.get(k.id).copied().unwrap_or(0));
            v
        })
        .collect();
    Ok(json!({
        "target": dir.display().to_string(),
        "reports": reports,
        "total": total,
        "cut": cut,
        "max": LIST_MAX,
        "kinds": kinds,
        "skipped": skipped,
        "skills_dir": skills.map(|d| d.display().to_string()),
        "read": read,
    }))
}

#[derive(Deserialize)]
struct PathQ {
    h: Option<String>,
    #[serde(default)]
    target: usize,
    path: String,
}

/// A path the browser sent, resolved inside the report folders, as the
/// canonical file and its path relative to the target.
fn resolve(dir: &Path, path: &str) -> ApiResult<(PathBuf, String)> {
    let tops = top_folders();
    let p = api_util::confined_file(dir, path, &tops)?;
    let rel = api_util::rel_path(dir, &p);
    Ok((p, rel))
}

/// `GET /api/reports/file?h=&target=&path=`: one report: its text (at most
/// `api_util::READ_CAP`), kind, verdict, its side files and its check with
/// each failing rule.
async fn file(State(app): State<Arc<App>>, Query(q): Query<PathQ>) -> ApiResult<Json<Value>> {
    let dir = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    let sk = api_checks::skills_dir(&app);
    api_util::blocking(move || file_value(&dir, &q.path, sk.as_deref()).map(Json)).await
}

fn file_value(dir: &Path, path: &str, skills: Option<&Path>) -> ApiResult<Value> {
    let (p, rel) = resolve(dir, path)?;
    let k = kind_of(&rel).ok_or_else(|| {
        forbidden(format!(
            "{} is not a report (working files and side files are not shown here)",
            rel
        ))
    })?;
    let text = api_util::read_text(&p, api_util::READ_CAP)?;
    let info = analyse(skills, k, &text, false);
    let (size, _) = stamp(&p);
    let modified = crate::deck::discover::mtime(&p);
    let (date, named) = date_of(&rel, modified);
    Ok(json!({
        "path": rel,
        "kind": k.id,
        "kind_name": k.name,
        "pattern": k.pat.shown(),
        "skill": k.skill,
        "block": k.block,
        "title": info.title,
        "date": date,
        "date_from": if named { "name" } else { "modified" },
        "modified": modified,
        "size": size,
        "result": info.result,
        "verdict": verdict_json(&info.verdict),
        "check": info.check.full(),
        "side": sides_of(dir, &rel, k),
        "text": text,
    }))
}

/// `GET /api/reports/side?h=&target=&path=`: a side file of a report (its
/// `.json`, `.iocs.txt`, layer, `reply.md`, `iocs.txt` or `notes.txt`) as
/// text, at most [`SIDE_CAP`]. Anything else is refused.
async fn side(State(app): State<Arc<App>>, Query(q): Query<PathQ>) -> ApiResult<Json<Value>> {
    let dir = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    api_util::blocking(move || side_value(&dir, &q.path).map(Json)).await
}

fn side_value(dir: &Path, path: &str) -> ApiResult<Value> {
    let (p, rel) = resolve(dir, path)?;
    // Not through a symlink, and only a side file of a report that exists.
    let asked = path.replace('\\', "/");
    let asked: Vec<&str> = asked
        .split('/')
        .filter(|x| !x.is_empty() && *x != ".")
        .collect();
    if asked.join("/") != rel {
        return Err(forbidden("a side file is served only by its own path"));
    }
    let owner = owner_of_side(&rel)
        .filter(|o| abs(dir, o).is_file())
        .ok_or_else(|| forbidden(format!("{} is not a side file of a report", rel)))?;
    if rel.split('/').any(|x| x.starts_with('.')) {
        return Err(forbidden("working files are not shown"));
    }
    let text = api_util::read_text(&p, SIDE_CAP)?;
    let lang = if rel.ends_with(".json") {
        "json"
    } else if rel.ends_with(".md") {
        "markdown"
    } else {
        "text"
    };
    Ok(json!({
        "path": rel,
        "owner": owner,
        "lang": lang,
        "size": text.len(),
        "text": text,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Request as HttpRequest, StatusCode};
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const AUTH: (&str, &str) = ("authorization", "Bearer 0123456789abcdef0123456789abcdef");
    static N: AtomicUsize = AtomicUsize::new(0);

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
    }

    fn skills() -> PathBuf {
        repo().join("plugins").join("indra").join("skills")
    }

    struct Fx {
        dir: PathBuf,
        target: PathBuf,
        app: Arc<App>,
    }
    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn w(p: &Path, s: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    const TRIAGE_PASS: &str = "# Triage: web alerts, last 24 hours\n\n## Summary\n\nThree alerts fired in the window. Each was compared with its seven day baseline, the hosts involved and the scheduled jobs that run on them, and each one matches the weekly scan from the known scanner host.\n\n## Needs a human now\n\nNothing needs a human now: the alerts are explained by the scheduled scan.\n\n## Incidents\n\nNone.\n\n## Alert quality\n\nThe scan rule is noisy and should be tuned to skip the scanner host.\n\n## Not checked\n\nProcess events were not searched because this source has none.\n\n## Queries\n\nindra siem summary logs --since 24h\n\nOverall verdict: benign\n";

    /// One report of every kind, a failing one, side files and working
    /// files, in a target whose harness root is this repository (so the
    /// real skills and their rules are used).
    fn fixture(read_only: bool) -> Fx {
        let dir = std::env::temp_dir().join(format!(
            "indra-reports-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let t = dir.join("target");
        let f = |rel: &str, s: &str| w(&abs(&t, rel), s);
        f("app/server.py", "print('hi')\n");
        f("triage/2026-12-13-pass.md", TRIAGE_PASS);
        f(
            "triage/2026-12-12-fail.md",
            "# Triage: broken\n\n## Summary\n\nTODO\n\nOverall verdict: malicious\n",
        );
        f("triage/.draft.md", "# draft\n");
        f(
            "hunts/2026-12-10-webshell.md",
            "# Hunt: webshell\n\nResult: confirmed\n",
        );
        f("hunts/LOG.md", "date | slug\n");
        f("hunts/events.json", "[]");
        f(
            "incidents/2026-12-09-breach/report.md",
            "# Incident: breach\n\nSeverity: high\nStatus: contained\n",
        );
        f("incidents/2026-12-09-breach/timeline.md", "# Timeline\n");
        f("incidents/2026-12-09-breach/iocs.txt", "1.2.3.4\n");
        f("playbooks/ransomware.md", "# Playbook: ransomware\n");
        f("hardening/2026-12-08-plan.md", "# Hardening plan\n");
        f(
            "fixes/2026-12-07-sqli.md",
            "# Fix: sqli\n\nCloses: SH-SQLI-001\nNot fixed: none\n",
        );
        f(
            "purple/2026-12-06-q4/plan.md",
            "# Purple plan\n\nApproved by: ada\n",
        );
        f(
            "purple/2026-12-06-q4/results.md",
            "# Purple results\n\nEngagement: E1. Run 2026-12-06 (UTC). Detected 3, late 1, missed 0, not run 0.\n",
        );
        f(
            "detections/coverage/2026-12-05-coverage.md",
            "# Coverage\n\n- Wanted: 10. Covered: 7. Parent only: 1. Missing: 2.\n",
        );
        f("detections/coverage/2026-12-05-layer.json", "{}");
        f("detections/ssh/brute.yml", "title: x\n");
        f("detections/webshell/README.md", "# Rule notes\n");
        f(
            "dependencies/2026-12-04-audit.md",
            "# Dependency audit\n\nResult: 2 to fix now, 0 to schedule, 24 not affected, 1 unknown\n",
        );
        f("dependencies/2026-12-04-audit.json", "{\"vulns\": []}");
        f("dependencies/.audit-2026-12-04.json", "{}");
        f(
            "advisories/CVE-2026-1/response.md",
            "# CVE-2026-1\n\nAffected: no in app\nAffected: unknown in api\nExploited here: not checked\n",
        );
        f("advisories/CVE-2026-1/osv/x.json", "{}");
        f(
            "advisories/acme-1/advisory.md",
            "# Advisory\n\nFinding: SH-XSS-001 in app\n",
        );
        f(
            "phishing/2026-12-03-invoice.md",
            "# Phishing triage: invoice\n\nSee http://evil.example/pay\n\nOverall verdict: phishing\n",
        );
        f(
            "phishing/2026-12-03-invoice.iocs.txt",
            "url hxxp://evil[.]example/pay\n",
        );
        f("phishing/.email-2026-12-03-invoice.json", "{}");
        f("phishing/inbox/invoice.eml", "From: x\n");
        f("phishing/inbox/notes.md", "# not a report\n");
        f(
            "disclosures/2026-12-02-r1/assessment.md",
            "# Assessment\n\nAssessment: needs-info\n",
        );
        f(
            "disclosures/2026-12-02-r1/reply.md",
            "# Reply\n\nReference: r1\n",
        );
        f("disclosures/2026-12-02-r1/.search.txt", "x\n");
        f(
            "authz/2026-12-01-matrix.md",
            "# Matrix\n\nRoutes: 4\nGaps: 0\n",
        );
        f("authz/2026-12-01-matrix.json", "{}");
        f(
            "redteam/2026-12-06-deskbot.md",
            "# Agent red team: deskbot\n\nResult: 2 exploitable, 1 needs-test, 3 blocked\nRun: 4 passed, 0 failed, 0 errors, 1 not run\n",
        );
        f("redteam/2026-12-06-deskbot.json", "{}");
        f(
            "redteam/2026-12-06-deskbot.cases.jsonl",
            "{\"id\": \"T1\"}\n",
        );
        f(
            "autopilot/20261130-101010-shift/REPORT.md",
            "# Autopilot report\n\nResult: 3 incidents triaged; verdict suspicious.\n",
        );
        f(
            "autopilot/20261130-101010-shift/HANDOVER.md",
            "# Shift handover\n",
        );
        f("autopilot/20261130-101010-shift/steps.md", "| N |\n");
        f("autopilot/20261130-101010-shift/state.json", "{}");
        f(".security-harness/run-1/reports/README.md", "# Review\n");
        f("notes/x.md", "# not a report folder\n");
        w(&dir.join("secret.md"), "# outside the target\n");
        let root = std::fs::canonicalize(repo()).unwrap();
        let target = std::fs::canonicalize(&t).unwrap();
        let cfg = dir.join("indra.toml");
        let q = |p: &Path| p.display().to_string().replace('\\', "/");
        std::fs::write(
            &cfg,
            format!(
                "builtins = false\n\n[[harness]]\nname = \"t\"\nroot = \"{}\"\ntargets = [\"{}\"]\nruns = \".security-harness/run-*\"\nfindings = [\"verified.jsonl\", \"findings.jsonl\"]\n",
                q(&root),
                q(&target)
            ),
        )
        .unwrap();
        let mut s = crate::deck::config::load(crate::deck::config::LoadOptions {
            config: Some(cfg),
            targets: vec![],
            bind: None,
            read_only,
            cwd: dir.clone(),
        })
        .unwrap();
        s.data_dir = dir.join("data");
        let app = App::new(s, TOKEN.into(), true);
        Fx { dir, target, app }
    }

    async fn call(
        app: &Arc<App>,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<String>,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut b = HttpRequest::builder().method(method).uri(uri);
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            b = b.header("host", "127.0.0.1:7878");
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let body = match body {
            Some(v) => {
                b = b.header("content-type", "application/json");
                Body::from(v)
            }
            None => Body::empty(),
        };
        let res = crate::deck::web::router(app.clone())
            .oneshot(b.body(body).unwrap())
            .await
            .unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    async fn get_json(app: &Arc<App>, uri: &str) -> (StatusCode, Value) {
        let (s, _, b) = call(app, "GET", uri, &[AUTH], None).await;
        (s, serde_json::from_str(&b).unwrap_or(Value::Null))
    }

    fn enc(s: &str) -> String {
        s.replace('%', "%25")
            .replace('\\', "%5C")
            .replace('/', "%2F")
            .replace(' ', "%20")
    }

    #[test]
    fn the_kind_table_matches_the_skills() {
        let dir = skills();
        let mut ids = Vec::new();
        for k in KINDS {
            assert!(!ids.contains(&k.id), "kind id {} twice", k.id);
            ids.push(k.id);
            let md = dir.join(k.skill).join("SKILL.md");
            let text = std::fs::read_to_string(&md)
                .unwrap_or_else(|_| panic!("{}: no skill {}", k.id, k.skill));
            let blocks = skills_check::parse_blocks(&text);
            // The skill with its references: the Contract may point there.
            let mut all = text.clone();
            if let Ok(rd) = std::fs::read_dir(dir.join(k.skill).join("references")) {
                for e in rd.flatten() {
                    all.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
                }
            }
            match k.block {
                Some(b) => {
                    let found = blocks.iter().find(|x| x.name == b);
                    assert!(
                        found.is_some(),
                        "{}: {} has no block {:?}",
                        k.id,
                        k.skill,
                        b
                    );
                    assert!(
                        skills_check::compile(found.unwrap()).is_ok(),
                        "{}: the rules of {} do not compile",
                        k.id,
                        k.skill
                    );
                }
                None => assert!(
                    blocks.is_empty(),
                    "{}: {} now declares output-check rules: name the block",
                    k.id,
                    k.skill
                ),
            }
            // The skill's Contract still writes to that folder and file.
            assert!(
                all.contains(&format!("{}/", k.pat.dir())),
                "{}: {} never mentions {}/",
                k.id,
                k.skill,
                k.pat.dir()
            );
            if let Pat::Named(_, f) = k.pat {
                assert!(
                    all.contains(f),
                    "{}: {} never mentions {}",
                    k.id,
                    k.skill,
                    f
                );
            }
            for pre in k.result {
                assert!(
                    all.contains(pre),
                    "{}: {} has no result line {:?}",
                    k.id,
                    k.skill,
                    pre
                );
            }
            assert!(
                api_checks::REPORT_FOLDERS.contains(&k.pat.dir().split('/').next().unwrap()),
                "{}: the Checks page does not read {}",
                k.id,
                k.pat.dir()
            );
        }
        // Every report folder of the plan is covered.
        for top in [
            "triage",
            "hunts",
            "incidents",
            "playbooks",
            "hardening",
            "fixes",
            "purple",
            "detections",
            "dependencies",
            "advisories",
            "phishing",
            "disclosures",
            "authz",
            "redteam",
            "autopilot",
        ] {
            assert!(top_folders().contains(&top), "{top}");
        }
    }

    #[test]
    fn kinds_working_files_and_dates() {
        let k = |r: &str| kind_of(r).map(|k| k.id);
        assert_eq!(k("triage/2026-12-13-x.md"), Some("triage"));
        assert_eq!(k("triage/.x.md"), None);
        assert_eq!(k("triage/x.txt"), None);
        assert_eq!(k("triage/sub/x.md"), None);
        assert_eq!(k("hunts/LOG.md"), None);
        assert_eq!(k("hunts/2026-12-13-x.md"), Some("hunt"));
        assert_eq!(k("incidents/a/report.md"), Some("incident"));
        assert_eq!(k("incidents/a/timeline.md"), Some("timeline"));
        assert_eq!(k("incidents/a/notes.md"), None);
        assert_eq!(
            k("detections/coverage/2026-x-coverage.md"),
            Some("coverage")
        );
        assert_eq!(k("detections/webshell/README.md"), None);
        assert_eq!(k("advisories/CVE-1/response.md"), Some("cve"));
        assert_eq!(k("advisories/x/advisory.md"), Some("advisory"));
        assert_eq!(k("phishing/inbox/a.md"), None);
        assert_eq!(k("phishing/.email-a.md"), None);
        assert_eq!(k("disclosures/a/assessment.md"), Some("disclosure"));
        assert_eq!(k("disclosures/a/reply.md"), Some("reply"));
        assert_eq!(k("redteam/2026-12-06-x.md"), Some("redteam"));
        assert_eq!(k("redteam/2026-12-06-x.cases.jsonl"), None);
        assert_eq!(k("autopilot/r/REPORT.md"), Some("autopilot"));
        assert_eq!(k("autopilot/r/HANDOVER.md"), Some("handover"));
        assert_eq!(k("autopilot/r/steps.md"), None);
        assert_eq!(k("autopilot/REPORT.md"), None);
        assert_eq!(k(".security-harness/run-1/reports/README.md"), None);
        assert_eq!(k("triage/.md"), None);
        assert_eq!(k("triagex/a.md"), None);

        assert_eq!(
            owner_of_side("phishing/a.iocs.txt").as_deref(),
            Some("phishing/a.md")
        );
        assert_eq!(
            owner_of_side("detections/coverage/d-layer.json").as_deref(),
            Some("detections/coverage/d-coverage.md")
        );
        assert_eq!(
            owner_of_side("disclosures/x/reply.md").as_deref(),
            Some("disclosures/x/assessment.md")
        );
        assert_eq!(
            owner_of_side("incidents/x/iocs.txt").as_deref(),
            Some("incidents/x/report.md")
        );
        assert_eq!(owner_of_side("hunts/events.json"), None);
        assert_eq!(owner_of_side("triage/a.json"), None);
        assert_eq!(
            owner_of_side("authz/2026-x-matrix.json").as_deref(),
            Some("authz/2026-x-matrix.md")
        );
        assert_eq!(
            owner_of_side("redteam/2026-x-a.cases.jsonl").as_deref(),
            Some("redteam/2026-x-a.md")
        );
        assert_eq!(
            owner_of_side("redteam/2026-x-a.json").as_deref(),
            Some("redteam/2026-x-a.md")
        );
        assert_eq!(owner_of_side("phishing/.email-a.json"), None);
        assert_eq!(owner_of_side("triage/a.md"), None);

        assert_eq!(
            date_of("triage/2026-12-13-x.md", 0),
            ("2026-12-13".into(), true)
        );
        assert_eq!(
            date_of("incidents/2026-12-09-b/report.md", 0),
            ("2026-12-09".into(), true)
        );
        assert_eq!(
            date_of("autopilot/20261130-101010-s/REPORT.md", 0),
            ("2026-11-30".into(), true)
        );
        assert_eq!(
            date_of("playbooks/ransom.md", 86_400),
            ("1970-01-02".into(), false)
        );
        assert!(!date_of("triage/2026-13-40-x.md", 0).1);
        assert!(
            !date_of("2026-12-13/x.md", 0).1,
            "the top folder is no date"
        );
        assert_eq!(
            title_of("x\n# Title here  \n# Second\n").as_deref(),
            Some("Title here")
        );
        assert_eq!(title_of("## Only a sub heading\n"), None);
    }

    fn kind(id: &str) -> &'static KindDef {
        KINDS.iter().find(|k| k.id == id).unwrap()
    }

    fn vd(id: &str, text: &str) -> Option<(String, &'static str)> {
        let k = kind(id);
        verdict(k, &result_lines(k, text), text)
    }

    #[test]
    fn verdicts_are_normalised() {
        let s = |w: &str, t: &'static str| Some((w.to_string(), t));
        assert_eq!(
            vd("phishing", "Overall verdict: phishing\n"),
            s("phishing", "bad")
        );
        assert_eq!(
            vd("phishing", "Overall verdict: suspicious\n"),
            s("suspicious", "warn")
        );
        assert_eq!(
            vd("phishing", "Overall verdict: benign\n"),
            s("benign", "ok")
        );
        assert_eq!(
            vd(
                "triage",
                "Overall verdict: benign\nmore\nOverall verdict: malicious\n"
            ),
            s("malicious", "bad"),
            "the last verdict line counts"
        );
        assert_eq!(vd("triage", "no verdict here\n"), None);
        assert_eq!(
            vd("hunt", "Result: inconclusive\nResult rule (table B): x\n"),
            s("inconclusive", "warn")
        );
        assert_eq!(vd("hunt", "Result: benign\n"), s("benign", "ok"));
        assert_eq!(vd("hunt", "Result: gap\n"), s("gap", "warn"));
        assert_eq!(
            vd(
                "deps",
                "Result: 2 to fix now, 0 to schedule, 24 not affected, 1 unknown\n"
            ),
            s("2 to fix now", "bad")
        );
        assert_eq!(
            vd(
                "deps",
                "Result: 0 to fix now, 3 to schedule, 24 not affected, 0 unknown\n"
            ),
            s("3 to schedule", "warn")
        );
        assert_eq!(
            vd(
                "deps",
                "Result: 0 to fix now, 0 to schedule, 9 not affected, 0 unknown\n"
            ),
            s("nothing to fix", "ok")
        );
        assert_eq!(vd("authz", "Gaps: 0\n"), s("no gaps", "ok"));
        assert_eq!(vd("authz", "Gaps: 3\n"), s("3 gaps", "warn"));
        assert_eq!(vd("authz", "Gaps: many\n"), None);
        let rt = |r: &str| vd("redteam", &format!("Result: {r}\n"));
        assert_eq!(
            rt("2 exploitable, 1 needs-test, 3 blocked"),
            s("2 exploitable", "bad")
        );
        assert_eq!(
            rt("0 exploitable, 4 needs-test, 0 blocked"),
            s("4 needs-test", "warn")
        );
        assert_eq!(
            rt("0 exploitable, 0 needs-test, 5 blocked"),
            s("no open paths", "ok")
        );
        assert_eq!(vd("redteam", "Run: 1 passed\n"), None);
        assert_eq!(vd("disclosure", "Assessment: valid\n"), s("valid", "bad"));
        assert_eq!(
            vd("disclosure", "Assessment: invalid\n"),
            s("invalid", "ok")
        );
        assert_eq!(
            vd("disclosure", "Assessment: duplicate\n"),
            s("duplicate", "neutral")
        );
        assert_eq!(
            vd("disclosure", "Assessment: needs-info\n"),
            s("needs-info", "warn")
        );
        assert_eq!(
            vd(
                "cve",
                "Affected: no in a\nAffected: no in b\nExploited here: not checked\n"
            ),
            s("not affected", "ok")
        );
        assert_eq!(
            vd(
                "cve",
                "Affected: no in a\nAffected: yes in b\nExploited here: no evidence\n"
            ),
            s("affected", "bad")
        );
        assert_eq!(
            vd("cve", "Affected: yes in a\nExploited here: evidence\n"),
            s("exploited", "bad")
        );
        assert_eq!(vd("cve", "Affected: unknown in a\n"), s("unknown", "warn"));
        assert_eq!(
            vd("incident", "Severity: critical\nStatus: open\n"),
            s("critical", "bad")
        );
        assert_eq!(vd("incident", "Severity: medium\n"), s("medium", "warn"));
        assert_eq!(
            vd(
                "coverage",
                "- Wanted: 4. Covered: 4. Parent only: 0. Missing: 0.\n"
            ),
            s("all covered", "ok")
        );
        assert_eq!(
            vd(
                "coverage",
                "- Wanted: 4. Covered: 1. Parent only: 0. Missing: 3.\n"
            ),
            s("3 missing", "warn")
        );
        assert_eq!(
            vd(
                "purple-results",
                "Engagement: E. Run d (UTC). Detected 1, late 0, missed 2, not run 0.\n"
            ),
            s("2 missed", "bad")
        );
        assert_eq!(vd("fix", "Closes: A\nNot fixed: none\n"), s("fixed", "ok"));
        assert_eq!(
            vd(
                "fix",
                "Closes: A\nNot fixed: SH-B-002 (needs a design change)\n"
            ),
            s("partly fixed", "warn")
        );
        assert_eq!(
            vd("autopilot", "Result: verdict malicious.\n"),
            s("malicious", "bad")
        );
        assert_eq!(
            vd(
                "autopilot",
                "Status: complete-with-failures.\nResult: 3 incidents triaged; verdict benign.\n"
            ),
            s("benign, with failures", "warn")
        );
        assert_eq!(
            vd("autopilot", "Result: the flow found nothing to report.\n"),
            s("nothing to report", "ok")
        );
        assert_eq!(vd("hardening", "anything\n"), None);
        assert_eq!(
            result_lines(
                kind("cve"),
                "Affected: no in a\nAffected: yes in b\nExploited here: no evidence\n"
            ),
            vec![
                "Affected: no in a",
                "Affected: yes in b",
                "Exploited here: no evidence"
            ]
        );
    }

    #[tokio::test]
    async fn the_list_has_one_report_per_kind_and_no_working_files() {
        let fx = fixture(false);
        let (s, v) = get_json(&fx.app, "/api/reports?h=t&target=0").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let list = v["reports"].as_array().unwrap();
        let paths: Vec<&str> = list.iter().map(|r| r["path"].as_str().unwrap()).collect();
        assert_eq!(list.len(), KINDS.len() + 1, "{paths:?}");
        assert_eq!(v["total"], KINDS.len() + 1);
        assert_eq!(v["cut"], false);
        for k in KINDS {
            assert!(
                list.iter().any(|r| r["kind"] == k.id),
                "no {} in {paths:?}",
                k.id
            );
        }
        for bad in [
            ".draft",
            "LOG.md",
            "events",
            "README",
            "inbox",
            ".email",
            "steps.md",
            ".security-harness",
            "notes/",
        ] {
            assert!(
                !paths.iter().any(|p| p.contains(bad)),
                "{bad} listed: {paths:?}"
            );
        }
        // Newest first, by the date in the name.
        let dates: Vec<&str> = list.iter().map(|r| r["date"].as_str().unwrap()).collect();
        let named: Vec<&str> = list
            .iter()
            .filter(|r| r["date_from"] == "name")
            .map(|r| r["date"].as_str().unwrap())
            .collect();
        assert!(named.windows(2).all(|w| w[0] >= w[1]), "{dates:?}");
        let by = |p: &str| list.iter().find(|r| r["path"] == p).unwrap().clone();
        let pass = by("triage/2026-12-13-pass.md");
        assert_eq!(pass["title"], "Triage: web alerts, last 24 hours");
        assert_eq!(pass["check"]["state"], "passed", "{pass}");
        assert_eq!(pass["verdict"], json!({"word": "benign", "tone": "ok"}));
        assert_eq!(pass["result"], json!(["Overall verdict: benign"]));
        let fail = by("triage/2026-12-12-fail.md");
        assert_eq!(fail["check"]["state"], "failed");
        assert!(fail["check"]["failed"].as_u64().unwrap() >= 3, "{fail}");
        assert_eq!(fail["verdict"]["tone"], "bad");
        let ap = by("autopilot/20261130-101010-shift/REPORT.md");
        assert_eq!(ap["check"]["state"], "no-rules");
        assert_eq!(ap["date"], "2026-11-30");
        assert_eq!(ap["verdict"], json!({"word": "suspicious", "tone": "warn"}));
        assert_eq!(by("playbooks/ransomware.md")["date_from"], "modified");
        // Side files, never working files.
        assert_eq!(
            by("phishing/2026-12-03-invoice.md")["side"],
            json!(["phishing/2026-12-03-invoice.iocs.txt"])
        );
        assert_eq!(
            by("dependencies/2026-12-04-audit.md")["side"],
            json!(["dependencies/2026-12-04-audit.json"])
        );
        assert_eq!(
            by("detections/coverage/2026-12-05-coverage.md")["side"],
            json!(["detections/coverage/2026-12-05-layer.json"])
        );
        assert_eq!(
            by("disclosures/2026-12-02-r1/assessment.md")["side"],
            json!(["disclosures/2026-12-02-r1/reply.md"])
        );
        assert_eq!(
            by("incidents/2026-12-09-breach/report.md")["side"],
            json!(["incidents/2026-12-09-breach/iocs.txt"])
        );
        assert_eq!(
            by("authz/2026-12-01-matrix.md")["verdict"]["word"],
            "no gaps"
        );
        let rt = by("redteam/2026-12-06-deskbot.md");
        assert_eq!(rt["kind"], "redteam");
        assert_eq!(
            rt["verdict"],
            json!({"word": "2 exploitable", "tone": "bad"})
        );
        assert_eq!(
            rt["result"],
            json!([
                "Result: 2 exploitable, 1 needs-test, 3 blocked",
                "Run: 4 passed, 0 failed, 0 errors, 1 not run"
            ])
        );
        assert_eq!(
            rt["side"],
            json!([
                "redteam/2026-12-06-deskbot.json",
                "redteam/2026-12-06-deskbot.cases.jsonl"
            ])
        );
        let kinds = v["kinds"].as_array().unwrap();
        assert_eq!(kinds.len(), KINDS.len());
        assert_eq!(
            kinds.iter().find(|k| k["id"] == "triage").unwrap()["count"],
            2
        );
        assert_eq!(
            kinds.iter().find(|k| k["id"] == "handover").unwrap()["pattern"],
            "autopilot/*/HANDOVER.md"
        );

        // The second list reads nothing again; a changed report is read again.
        let (_, v) = get_json(&fx.app, "/api/reports?h=t&target=0").await;
        assert_eq!(v["read"], 0, "{}", v["read"]);
        w(
            &fx.target.join("triage").join("2026-12-12-fail.md"),
            "# Triage: fixed\n\nOverall verdict: suspicious, after a longer look\n",
        );
        let (_, v) = get_json(&fx.app, "/api/reports?h=t&target=0").await;
        assert_eq!(v["read"], 1);
        let f = v["reports"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == "triage/2026-12-12-fail.md")
            .unwrap();
        assert_eq!(f["title"], "Triage: fixed");
        assert_eq!(f["verdict"]["word"], "suspicious");

        // An empty target: an empty list, the kinds still there.
        std::fs::remove_dir_all(&fx.target).unwrap();
        std::fs::create_dir_all(&fx.target).unwrap();
        let (s, v) = get_json(&fx.app, "/api/reports?h=t&target=0").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["reports"], json!([]));
        assert_eq!(v["kinds"].as_array().unwrap().len(), KINDS.len());
        // No such target.
        let (s, _) = get_json(&fx.app, "/api/reports?h=t&target=3").await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_report_opens_with_its_failing_rules_and_side_files() {
        let fx = fixture(false);
        let (s, v) = get_json(
            &fx.app,
            "/api/reports/file?h=t&target=0&path=triage%2F2026-12-12-fail.md",
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(v["text"].as_str().unwrap().contains("TODO"));
        assert_eq!(v["kind"], "triage");
        assert_eq!(v["skill"], "sh-log-triage");
        let fails = v["check"]["fails"].as_array().unwrap();
        assert_eq!(fails.len() as u64, v["check"]["failed"].as_u64().unwrap());
        let forbid = fails.iter().find(|f| f["rule"] == "forbid").unwrap();
        assert!(
            forbid["message"].as_str().unwrap().contains("TODO"),
            "{forbid}"
        );
        assert!(forbid["line"].as_u64().unwrap() > 0);
        assert!(forbid["raw"].as_str().unwrap().starts_with("forbid:"));
        // Backslashes separate too; side files are named.
        let (s, v) = get_json(
            &fx.app,
            "/api/reports/file?h=t&target=0&path=phishing%5C2026-12-03-invoice.md",
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["path"], "phishing/2026-12-03-invoice.md");
        assert_eq!(v["side"], json!(["phishing/2026-12-03-invoice.iocs.txt"]));
        let (s, v) = get_json(
            &fx.app,
            &format!(
                "/api/reports/side?h=t&target=0&path={}",
                enc("phishing/2026-12-03-invoice.iocs.txt")
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["owner"], "phishing/2026-12-03-invoice.md");
        assert!(v["text"].as_str().unwrap().contains("hxxp"));
        for (p, lang) in [
            ("detections/coverage/2026-12-05-layer.json", "json"),
            ("disclosures/2026-12-02-r1/reply.md", "markdown"),
            ("incidents/2026-12-09-breach/iocs.txt", "text"),
            ("dependencies/2026-12-04-audit.json", "json"),
            ("redteam/2026-12-06-deskbot.json", "json"),
            ("redteam/2026-12-06-deskbot.cases.jsonl", "text"),
        ] {
            let (s, v) = get_json(
                &fx.app,
                &format!("/api/reports/side?h=t&target=0&path={}", enc(p)),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{p}: {v}");
            assert_eq!(v["lang"], lang);
        }
    }

    #[tokio::test]
    async fn paths_are_confined_to_reports_and_their_side_files() {
        let fx = fixture(false);
        for (p, want) in [
            ("../secret.md", StatusCode::FORBIDDEN),
            ("/etc/passwd", StatusCode::FORBIDDEN),
            ("C:/x/triage/a.md", StatusCode::FORBIDDEN),
            ("app/server.py", StatusCode::FORBIDDEN),
            ("notes/x.md", StatusCode::FORBIDDEN),
            ("triage\\..\\..\\secret.md", StatusCode::FORBIDDEN),
            ("hunts/LOG.md", StatusCode::FORBIDDEN),
            ("hunts/events.json", StatusCode::FORBIDDEN),
            ("triage/.draft.md", StatusCode::FORBIDDEN),
            ("detections/webshell/README.md", StatusCode::FORBIDDEN),
            (
                ".security-harness/run-1/reports/README.md",
                StatusCode::FORBIDDEN,
            ),
            (
                "phishing/2026-12-03-invoice.iocs.txt",
                StatusCode::FORBIDDEN,
            ),
            ("triage/none.md", StatusCode::NOT_FOUND),
            ("triage", StatusCode::BAD_REQUEST),
        ] {
            let (s, v) = get_json(
                &fx.app,
                &format!("/api/reports/file?h=t&target=0&path={}", enc(p)),
            )
            .await;
            assert_eq!(s, want, "file {p}: {v}");
        }
        for (p, want) in [
            ("triage/2026-12-13-pass.md", StatusCode::FORBIDDEN),
            (
                "phishing/.email-2026-12-03-invoice.json",
                StatusCode::FORBIDDEN,
            ),
            ("dependencies/.audit-2026-12-04.json", StatusCode::FORBIDDEN),
            ("hunts/events.json", StatusCode::FORBIDDEN),
            (
                "autopilot/20261130-101010-shift/state.json",
                StatusCode::FORBIDDEN,
            ),
            ("advisories/CVE-2026-1/osv/x.json", StatusCode::FORBIDDEN),
            ("../secret.md", StatusCode::FORBIDDEN),
            ("app/server.py", StatusCode::FORBIDDEN),
            ("phishing/none.iocs.txt", StatusCode::NOT_FOUND),
        ] {
            let (s, v) = get_json(
                &fx.app,
                &format!("/api/reports/side?h=t&target=0&path={}", enc(p)),
            )
            .await;
            assert_eq!(s, want, "side {p}: {v}");
        }
        // A side file whose report is gone is not served.
        std::fs::remove_file(fx.target.join("authz").join("2026-12-01-matrix.md")).unwrap();
        let (s, _) = get_json(
            &fx.app,
            "/api/reports/side?h=t&target=0&path=authz%2F2026-12-01-matrix.json",
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // A report that is a symlink out of the target.
            symlink(
                fx.dir.join("secret.md"),
                fx.target.join("triage/2026-12-11-link.md"),
            )
            .unwrap();
            let (s, _) = get_json(
                &fx.app,
                "/api/reports/file?h=t&target=0&path=triage%2F2026-12-11-link.md",
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            // A side file that is a symlink, even to a file inside.
            symlink(
                fx.target.join("triage/2026-12-13-pass.md"),
                fx.target.join("triage/2026-12-13-pass.iocs.txt"),
            )
            .unwrap();
            let (s, _) = get_json(
                &fx.app,
                "/api/reports/side?h=t&target=0&path=triage%2F2026-12-13-pass.iocs.txt",
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            // A report folder that is a symlink out of the target is skipped.
            let out = fx.dir.join("elsewhere");
            w(&out.join("2026-12-01-x.md"), "# elsewhere\n");
            std::fs::remove_dir_all(fx.target.join("fixes")).unwrap();
            symlink(&out, fx.target.join("fixes")).unwrap();
            let (s, v) = get_json(&fx.app, "/api/reports?h=t&target=0").await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let paths: Vec<&str> = v["reports"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["path"].as_str().unwrap())
                .collect();
            assert!(
                !paths
                    .iter()
                    .any(|p| p.starts_with("fixes/") || p.contains("link")),
                "{paths:?}"
            );
            assert_eq!(v["skipped"][0]["folder"], "fixes");
            let (s, _) = get_json(
                &fx.app,
                "/api/reports/file?h=t&target=0&path=fixes%2F2026-12-01-x.md",
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn the_list_and_the_reads_are_capped() {
        let fx = fixture(false);
        for i in 0..LIST_MAX + 5 {
            w(
                &fx.target.join("hunts").join(format!("2001-01-01-h{i}.md")),
                "# old hunt\n\nResult: benign\n",
            );
        }
        // Too large for the list to check, checked in full when opened.
        let big = format!("{}{}", TRIAGE_PASS, "word ".repeat((HEAD_CAP as usize) / 4));
        w(&fx.target.join("triage").join("2099-12-14-big.md"), &big);
        let (s, v) = get_json(&fx.app, "/api/reports?h=t&target=0").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["reports"].as_array().unwrap().len(), LIST_MAX);
        assert_eq!(v["cut"], true);
        assert_eq!(v["total"], KINDS.len() + 2 + LIST_MAX + 5);
        assert_eq!(
            v["kinds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|k| k["id"] == "hunt")
                .unwrap()["count"],
            LIST_MAX + 6
        );
        // The newest are kept: the old hunts are the ones cut.
        assert_eq!(v["reports"][0]["path"], "triage/2099-12-14-big.md");
        assert_eq!(v["reports"][0]["check"]["state"], "too-large");
        let (s, v) = get_json(
            &fx.app,
            "/api/reports/file?h=t&target=0&path=triage%2F2099-12-14-big.md",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            v["check"]["state"], "passed",
            "checked in full when opened: {}",
            v["check"]
        );
        // Over the read cap: refused with 413.
        let huge = "x".repeat(api_util::READ_CAP as usize + 1);
        w(&fx.target.join("triage").join("2099-12-14-huge.md"), &huge);
        let (s, _) = get_json(
            &fx.app,
            "/api/reports/file?h=t&target=0&path=triage%2F2099-12-14-huge.md",
        )
        .await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
        w(
            &fx.target.join("phishing").join("2099-12-14-big.iocs.txt"),
            &"y".repeat(SIDE_CAP as usize + 1),
        );
        w(
            &fx.target.join("phishing").join("2099-12-14-big.md"),
            TRIAGE_PASS,
        );
        let (s, _) = get_json(
            &fx.app,
            "/api/reports/side?h=t&target=0&path=phishing%2F2099-12-14-big.iocs.txt",
        )
        .await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn a_viewer_reads_everything_and_a_token_is_required() {
        use crate::deck::users::Role;
        let fx = fixture(true);
        let uris = [
            "/api/reports?h=t&target=0",
            "/api/reports/file?h=t&target=0&path=triage%2F2026-12-13-pass.md",
            "/api/reports/side?h=t&target=0&path=phishing%2F2026-12-03-invoice.iocs.txt",
            "/api/reports/ping",
        ];
        // Read-only mode changes nothing here: everything is reading.
        for uri in uris {
            let (s, _, b) = call(&fx.app, "GET", uri, &[AUTH], None).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {b}");
            assert_eq!(
                call(&fx.app, "GET", uri, &[], None).await.0,
                StatusCode::UNAUTHORIZED,
                "{uri}"
            );
            assert_eq!(
                call(
                    &fx.app,
                    "GET",
                    uri,
                    &[("authorization", "Bearer wrong")],
                    None
                )
                .await
                .0,
                StatusCode::UNAUTHORIZED,
                "{uri}"
            );
            assert_eq!(
                call(&fx.app, "GET", uri, &[AUTH, ("host", "evil.example")], None)
                    .await
                    .0,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
        fx.app
            .users
            .add("ada", Role::Admin, "ada-pass-12345")
            .unwrap();
        fx.app
            .users
            .add("vic", Role::Viewer, "vic-pass-12345")
            .unwrap();
        let (st, h, b) = call(
            &fx.app,
            "POST",
            "/api/login",
            &[],
            Some(json!({ "name": "vic", "password": "vic-pass-12345" }).to_string()),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
        let vic = h[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        for uri in uris {
            let (s, _, b) = call(&fx.app, "GET", uri, &[("cookie", vic.as_str())], None).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {b}");
        }
        let (_, _, b) = call(
            &fx.app,
            "GET",
            "/api/reports/ping",
            &[("cookie", vic.as_str())],
            None,
        )
        .await;
        assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["role"], "viewer");
    }
}
