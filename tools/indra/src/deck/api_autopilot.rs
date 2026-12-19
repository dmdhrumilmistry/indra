//! `/api/autopilot/*`: the API of the Autopilot page (`ui/pages/autopilot.js`).
//!
//! Roles (`users::needed`): Viewer to read, Operator to change or start anything.
//! Nothing here starts or writes anything: the page starts `sh-autopilot`
//! through `POST /api/procs` like every agent button.
//!
//! - `GET /api/autopilot/flows`: the flows of the `sh-autopilot` skill, read at
//!   request time from the plugin's `references/flows.md` (never a list kept
//!   here): the `flow_data` heredoc of the prelude (the authoritative rows), the
//!   `pick_data` heredoc (the words that pick a flow), the `downgrades` function
//!   (what a flow needs), and the paragraph under each `### Flow` heading (its
//!   meaning). The `ask:` values come from the argument-hint of `SKILL.md`.
//! - `GET /api/autopilot/runs?target=`: the run folders under
//!   `<target>/autopilot/`, newest first, each summarised from `state.json`,
//!   `steps.md` and `REPORT.md`. A broken folder is listed with what could be
//!   read and the problems, never an error for the whole list.
//! - `GET /api/autopilot/run?target=&id=`: one run: the state, the ledger as
//!   rows with resolved evidence links, `PLAN.md`, `REPORT.md`, `HANDOVER.md`,
//!   `verdicts.txt`, the files of the folder and whether `resume` would pick it.
//!
//! Every file is model-written and so untrusted: it is returned as text and
//! the page renders it as text (or through `mdOrSource`). Paths are read only
//! inside the target, through `api_util::confined` with `autopilot` as the
//! allowed top folder (evidence links are checked with `confined` too).

use crate::deck::api_util::{self, bad, not_found, ApiResult, App};
use axum::extract::{Query, Request, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// This page's routes, merged into the console's router behind its guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/autopilot/ping", get(ping))
        .route("/api/autopilot/flows", get(flows))
        .route("/api/autopilot/runs", get(runs))
        .route("/api/autopilot/run", get(run))
}

/// `GET /api/autopilot/ping`: the page and its API are wired.
async fn ping(req: Request) -> Json<Value> {
    api_util::ping("autopilot", &req)
}

/// The top folder of the target every read here stays under.
const TOP: &str = "autopilot";
/// The most run folders listed.
const RUNS_CAP: usize = 300;
/// Caps per file.
const STATE_CAP: u64 = 1 << 20;
const LEDGER_CAP: u64 = 2 << 20;
const TEXT_CAP: u64 = 1 << 20;
/// A `running` run whose files changed this recently is probably live.
const LIVE_SECS: u64 = 600;

/// The folders whose Markdown files the Reports page opens
/// (`#/reports/open/<target>/<path>`).
const REPORT_TOPS: &[&str] = &[
    "triage",
    "hunts",
    "incidents",
    "playbooks",
    "hardening",
    "fixes",
    "purple",
    "dependencies",
    "advisories",
    "phishing",
    "disclosures",
    "authz",
    "redteam",
    "autopilot",
];

// ---- the skill's files -------------------------------------------------------------

/// The plugin's skills folder: the indra repository the console sees (its
/// harnesses' roots, then the folder it was started in, as the Tools page
/// finds it), else a harness root's `skills/` that holds `sh-autopilot`.
fn skills_dir(app: &App) -> Option<PathBuf> {
    let s = app.settings();
    let roots: Vec<PathBuf> = s
        .harnesses
        .iter()
        .map(|h| h.root.clone())
        .chain(std::env::current_dir().ok())
        .collect();
    roots
        .iter()
        .filter_map(|r| crate::skills::find_repo(r))
        .map(|r| r.join("plugins").join("indra").join("skills"))
        .chain(roots.iter().map(|r| r.join("skills")))
        .find(|d| d.join("sh-autopilot").join("SKILL.md").is_file())
}

fn flows_md(skills: &Path) -> PathBuf {
    skills
        .join("sh-autopilot")
        .join("references")
        .join("flows.md")
}

/// One row of a flow, as `flow_data` holds it (`@include` lines expanded).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Step {
    pub id: String,
    /// `skill`, `cmd`, `gate` or `report`.
    pub kind: String,
    /// The skill name, the command line, the gate id, or the report function.
    pub what: String,
    /// What the ledger's "What" column shows for it (`step_begin`'s `row_label`).
    pub label: String,
    pub args: String,
    /// The run-only-if names, all of which must be true.
    pub only_if: Vec<String>,
    pub produces: String,
    pub done_when: String,
    /// `retry`, `skip` or `stop`.
    pub on_failure: String,
    /// `fixed`, `gaps`, `retest` or `sources`: one row per item; empty: one row.
    pub each: String,
    /// The flow this row was included from (`@include`), if any.
    pub from: Option<String>,
}

/// What a flow needs, from the `downgrades` function.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Need {
    /// `source code`, `indra`, `jq`, `data source`, `gh`, `engagement`, `git` or `other`.
    pub need: String,
    /// `required` (the run stops without it) or `optional` (rows are skipped, or it plans only).
    pub level: String,
    /// The skill's own messages for it, placeholders put in words.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Flow {
    pub id: String,
    pub meaning: String,
    /// `flows.md` when the paragraph under the flow's heading said it, else `steps`.
    pub meaning_from: String,
    /// The words that pick this flow (`pick_data`).
    pub words: Vec<String>,
    /// Its place in `pick_data`: `pick_flow` tries the flows in this order
    /// and the first whose words match wins (none: never picked by words).
    pub pick_rank: Option<usize>,
    /// The data source: `required`, `optional` or `none`.
    pub source: String,
    pub needs: Vec<Need>,
    pub steps: Vec<Step>,
}

/// The lines of a heredoc `<<'NAME'` ... `NAME` inside `lines`.
fn heredoc<'a>(lines: &[&'a str], name: &str) -> Option<Vec<&'a str>> {
    let open = format!("<<'{}'", name);
    let start = lines.iter().position(|l| l.contains(&open))?;
    let rest = &lines[start + 1..];
    let end = rest.iter().position(|l| l.trim_end() == name)?;
    Some(rest[..end].to_vec())
}

/// `step_begin`'s ledger label of a row.
fn label(kind: &str, what: &str) -> String {
    match kind {
        "skill" => what.to_string(),
        "cmd" => format!("cmd:{}", what.split_whitespace().next().unwrap_or("")),
        "gate" => format!("gate:{}", what),
        "report" => "report".to_string(),
        k => format!("{}:{}", k, what),
    }
}

fn humanize(msg: &str) -> String {
    let m = msg
        .replace("$WD", "the target folder")
        .replace("$PLR/", "the plugin's ")
        .replace("$PLR", "the plugin folder");
    // A shell substitution or variable the page cannot evaluate becomes a neutral word.
    let mut out = String::with_capacity(m.len());
    let b: Vec<char> = m.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '$' && i + 1 < b.len() && b[i + 1] == '(' {
            let mut depth = 0usize;
            let mut j = i + 1;
            while j < b.len() {
                if b[j] == '(' {
                    depth += 1;
                } else if b[j] == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            out.push_str("(the value from the request)");
            i = j + 1;
        } else if b[i] == '$' {
            let mut j = i + 1;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == '_') {
                j += 1;
            }
            out.push_str("(a value)");
            i = j;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out.trim().to_string()
}

/// The need a `downgrades` message is about.
fn need_of(msg: &str) -> &'static str {
    let m = msg.to_ascii_lowercase();
    if m.contains("source files") {
        "source code"
    } else if m.contains("siem source") || m.contains("data source") {
        "data source"
    } else if m.contains("named in the request") || m.contains("are named") {
        "a file or id in the request"
    } else if m.contains("verified.jsonl") || m.contains("review run") {
        "a review run"
    } else if m.contains("indra binary")
        || m.contains("this indra has no")
        || m.contains("no indra")
    {
        "indra"
    } else if m.contains("python3") {
        "python3"
    } else if m.contains("needs jq") || m.contains("install jq") {
        "jq"
    } else if m.contains("engagement") {
        "engagement"
    } else if m.contains("gh ") || m.contains("gh auth") {
        "gh"
    } else if m.contains("git repository") {
        "git"
    } else {
        "other"
    }
}

/// The flow names a `downgrades` line tests: `case "$f" in a|b) ...` and `[ "$f" = a ]`.
fn flows_named(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(i) = rest.find("case \"$f\" in ") {
        let after = &rest[i + "case \"$f\" in ".len()..];
        if let Some(j) = after.find(')') {
            out.extend(after[..j].split('|').map(|s| s.trim().to_string()));
            rest = &after[j..];
        } else {
            break;
        }
    }
    let mut rest = line;
    while let Some(i) = rest.find("\"$f\" = ") {
        let after = &rest[i + "\"$f\" = ".len()..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        if !name.is_empty() {
            out.push(name);
        }
        rest = after;
    }
    out.retain(|n| !n.is_empty() && n != "*");
    out.dedup();
    out
}

/// The `STOP:` or `Downgrade:` message of a line, with its level.
fn message(line: &str) -> Option<(&'static str, String)> {
    for (key, level) in [("STOP: ", "required"), ("Downgrade: ", "optional")] {
        if let Some(i) = line.find(key) {
            let m = &line[i + key.len()..];
            let end = m.find('"').unwrap_or(m.len());
            return Some((level, humanize(&m[..end])));
        }
    }
    None
}

/// What each flow needs, from the body of the prelude's `downgrades` function.
fn parse_needs(prelude: &[&str]) -> BTreeMap<String, Vec<Need>> {
    let mut out: BTreeMap<String, Vec<Need>> = BTreeMap::new();
    let Some(start) = prelude.iter().position(|l| l.starts_with("downgrades(){")) else {
        return out;
    };
    let mut cur: Vec<String> = Vec::new();
    for (k, line) in prelude[start..].iter().enumerate() {
        if k > 0 && !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }
        // A line that names flows starts a test; the lines after it that name
        // none continue it (the `alert` test spans three lines).
        let named = flows_named(line);
        if !named.is_empty() {
            cur = named;
        }
        let Some((level, note)) = message(line) else {
            continue;
        };
        if note.starts_with("unknown flow") {
            continue;
        }
        let need = need_of(&note);
        for f in &cur {
            let list = out.entry(f.clone()).or_default();
            match list.iter_mut().find(|n| n.need == need) {
                Some(n) => {
                    if level == "required" {
                        n.level = "required".into();
                    }
                    if !n.notes.contains(&note) {
                        n.notes.push(note.clone());
                    }
                }
                None => list.push(Need {
                    need: need.into(),
                    level: level.into(),
                    notes: vec![note.clone()],
                }),
            }
        }
    }
    out
}

/// The paragraph under each `### Flow \`name\`` heading, before its table.
fn parse_meanings(after: &[&str]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < after.len() {
        let l = after[i].trim();
        if let Some(rest) = l.strip_prefix("### Flow `") {
            let name = rest.trim_end_matches('`').trim().to_string();
            let mut text = Vec::new();
            i += 1;
            while i < after.len() {
                let t = after[i].trim();
                if t.starts_with('|') || t.starts_with('#') {
                    break;
                }
                if !t.is_empty() {
                    text.push(t);
                }
                i += 1;
            }
            out.insert(name, text.join(" "));
            continue;
        }
        i += 1;
    }
    out
}

/// The flows of `flows.md`, in the order of the flow data. Errors name what
/// is missing, so a format change shows up as a clear message (and a failing
/// test) instead of an empty list.
pub fn parse_flows(text: &str) -> Result<Vec<Flow>, String> {
    let lines: Vec<&str> = text.lines().collect();
    let b = lines
        .iter()
        .position(|l| l.starts_with("#PRELUDE-BEGIN"))
        .ok_or("flows.md has no #PRELUDE-BEGIN line")?;
    let e = lines
        .iter()
        .position(|l| l.starts_with("#PRELUDE-END"))
        .ok_or("flows.md has no #PRELUDE-END line")?;
    if e <= b {
        return Err("#PRELUDE-END comes before #PRELUDE-BEGIN in flows.md".into());
    }
    let prelude = &lines[b + 1..e];
    let data =
        heredoc(prelude, "FLOWDATA").ok_or("the prelude has no flow_data heredoc (FLOWDATA)")?;

    // flow -> raw rows, in order; a row is [flow, id, kind, what, args, conds, produces, done, onfail, each].
    let mut order: Vec<String> = Vec::new();
    let mut raw: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
    for l in data {
        let l = l.trim_end();
        if l.trim().is_empty() || l.trim_start().starts_with('#') {
            continue;
        }
        let mut f: Vec<String> = l.splitn(10, '|').map(str::to_string).collect();
        if f.len() < 9 {
            return Err(format!(
                "a flow_data line has {} fields, not 10: {}",
                f.len(),
                l
            ));
        }
        f.resize(10, String::new());
        if !order.contains(&f[0]) {
            order.push(f[0].clone());
        }
        raw.entry(f[0].clone()).or_default().push(f);
    }
    if order.is_empty() {
        return Err("flow_data holds no rows".into());
    }

    fn expand(
        flow: &str,
        raw: &BTreeMap<String, Vec<Vec<String>>>,
        depth: usize,
    ) -> Result<Vec<Step>, String> {
        if depth > 4 {
            return Err(format!("@include goes too deep at flow {}", flow));
        }
        let mut out = Vec::new();
        for f in raw.get(flow).map(Vec::as_slice).unwrap_or(&[]) {
            if f[1] == "@include" {
                let (src, first, last, extra) = (&f[2], &f[3], &f[4], &f[5]);
                let rows = expand(src, raw, depth + 1)?;
                let a = rows
                    .iter()
                    .position(|r| &r.id == first)
                    .ok_or(format!("@include in {}: no row {} in {}", flow, first, src))?;
                let z = rows
                    .iter()
                    .position(|r| &r.id == last)
                    .ok_or(format!("@include in {}: no row {} in {}", flow, last, src))?;
                for r in &rows[a..=z.max(a)] {
                    let mut r = r.clone();
                    if !extra.is_empty() {
                        r.only_if.push(extra.clone());
                    }
                    r.from.get_or_insert_with(|| src.clone());
                    out.push(r);
                }
                continue;
            }
            out.push(Step {
                id: f[1].clone(),
                kind: f[2].clone(),
                what: f[3].clone(),
                label: label(&f[2], &f[3]),
                args: f[4].clone(),
                only_if: f[5]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                produces: f[6].clone(),
                done_when: f[7].clone(),
                on_failure: f[8].clone(),
                each: f[9].clone(),
                from: None,
            });
        }
        Ok(out)
    }

    let picks: Vec<(String, Vec<String>)> = heredoc(prelude, "PICKDATA")
        .unwrap_or_default()
        .iter()
        .filter_map(|l| l.split_once(':'))
        .map(|(f, w)| {
            (
                f.trim().to_string(),
                w.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect(),
            )
        })
        .collect();
    let needs = parse_needs(prelude);
    let meanings = parse_meanings(&lines[e + 1..]);

    let mut out = Vec::new();
    for id in &order {
        let steps = expand(id, &raw, 0)?;
        let (meaning, from) = match meanings.get(id).filter(|m| !m.is_empty()) {
            Some(m) => (m.clone(), "flows.md"),
            None => {
                let mut skills: Vec<&str> = Vec::new();
                for s in steps.iter().filter(|s| s.kind == "skill") {
                    if !skills.contains(&s.what.as_str()) {
                        skills.push(&s.what);
                    }
                }
                let m = match skills.len() {
                    0 => "Runs the flow's commands and writes a report.".to_string(),
                    1 => format!("Runs {} and writes a report.", skills[0]),
                    n => format!(
                        "Runs {} and {}, then writes a report.",
                        skills[..n - 1].join(", "),
                        skills[n - 1]
                    ),
                };
                (m, "steps")
            }
        };
        let need = needs.get(id).cloned().unwrap_or_default();
        let source = match need.iter().find(|n| n.need == "data source") {
            Some(n) => n.level.clone(),
            None if steps.iter().any(|s| {
                s.args.contains("<source>")
                    || s.what.contains("<source>")
                    || s.only_if.iter().any(|c| c == "SOURCE")
            }) =>
            {
                "optional".to_string()
            }
            None => "none".to_string(),
        };
        out.push(Flow {
            id: id.clone(),
            meaning,
            meaning_from: from.into(),
            words: picks
                .iter()
                .find(|(f, _)| f == id)
                .map(|(_, w)| w.clone())
                .unwrap_or_default(),
            pick_rank: picks.iter().position(|(f, _)| f == id),
            source,
            needs: need,
            steps,
        });
    }
    Ok(out)
}

/// The `ask:` values and the default, from SKILL.md (argument-hint and the
/// parser's starting value); the documented values when it cannot be read.
fn ask_values(skill_md: &str) -> (Vec<String>, String) {
    let vals = skill_md
        .lines()
        .find(|l| l.starts_with("argument-hint:"))
        .and_then(|l| l.split("ask:").nth(1))
        .map(|r| {
            r.chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '|' || *c == '-')
                .collect::<String>()
        })
        .map(|r| {
            r.split('|')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["never".into(), "gates".into(), "always".into()]);
    let def = skill_md
        .split("P_ASK=")
        .nth(1)
        .map(|r| {
            r.chars()
                .take_while(|c| c.is_ascii_lowercase())
                .collect::<String>()
        })
        .filter(|d| vals.contains(d))
        .unwrap_or_else(|| "gates".into());
    (vals, def)
}

/// `GET /api/autopilot/flows`: the flows the skill defines, read now.
async fn flows(State(app): State<Arc<App>>) -> ApiResult<Json<Value>> {
    let skills = skills_dir(&app);
    let config = app
        .settings()
        .config_path
        .as_ref()
        .map(|p| p.display().to_string());
    api_util::blocking(move || {
        let Some(sk) = skills else {
            return Ok(Json(json!({
                "found": false, "skills": null, "file": null, "flows": [], "config": config,
                "ask": ["never", "gates", "always"], "ask_default": "gates",
                "error": "skills folder not found: this console does not see the indra plugin (plugins/indra/skills with sh-autopilot). Start indra serve from the indra repository, or from a folder that holds the plugin, to list the flows here.",
            })));
        };
        let file = flows_md(&sk);
        let skill_md =
            api_util::read_text(&sk.join("sh-autopilot").join("SKILL.md"), TEXT_CAP)
                .unwrap_or_default();
        let (ask, ask_default) = ask_values(&skill_md);
        let hint = skill_md
            .lines()
            .find_map(|l| l.strip_prefix("argument-hint:"))
            .map(|s| s.trim().trim_matches('"').to_string());
        let base = json!({
            "skills": sk.display().to_string(), "file": file.display().to_string(),
            "config": config, "ask": ask, "ask_default": ask_default, "argument_hint": hint,
        });
        let parsed = api_util::read_text(&file, TEXT_CAP)
            .map_err(|e| e.1)
            .and_then(|t| parse_flows(&t));
        let mut v = base;
        match parsed {
            Ok(list) => {
                v["found"] = json!(true);
                v["flows"] = json!(list);
            }
            Err(e) => {
                v["found"] = json!(false);
                v["flows"] = json!([]);
                v["error"] = json!(format!("could not read the flows from {}: {}", file.display(), e));
            }
        }
        Ok(Json(v))
    })
    .await
}

// ---- run folders ---------------------------------------------------------------------

/// A run id: one plain path segment (what Step 0.3 makes: date, time, slug, `x`s).
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn check_id(id: &str) -> ApiResult<()> {
    if id.contains('/') || id.contains('\\') {
        return Err(api_util::forbidden(
            "a run id is one folder name, without separators",
        ));
    }
    if !valid_id(id) {
        return Err(bad(
            "not a run id (letters, digits, '-', '_' and '.'; not starting with '.')",
        ));
    }
    Ok(())
}

/// One ledger row of `steps.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRow {
    pub n: u64,
    pub step: String,
    pub what: String,
    pub started: String,
    pub ended: String,
    pub result: String,
    pub evidence: String,
    pub note: String,
}

/// The rows of `steps.md`: lines `| N | Flow step | What | Started UTC | Ended
/// UTC | Result | Evidence | Note |` whose first cell is a number. Extra cells
/// (a `|` the writer did not replace) go to the note; short rows are padded.
pub fn parse_ledger(text: &str) -> Vec<LedgerRow> {
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if !t.starts_with('|') {
            continue;
        }
        let inner = t.trim_start_matches('|');
        let inner = inner.strip_suffix('|').unwrap_or(inner);
        let mut c: Vec<String> = inner.split('|').map(|x| x.trim().to_string()).collect();
        let Ok(n) = c[0].parse::<u64>() else { continue };
        if c.len() > 8 {
            let extra = c.split_off(8).join(" / ");
            c[7] = format!("{} / {}", c[7], extra);
        }
        c.resize(8, String::new());
        out.push(LedgerRow {
            n,
            step: c[1].clone(),
            what: c[2].clone(),
            started: c[3].clone(),
            ended: c[4].clone(),
            result: c[5].clone(),
            evidence: c[6].clone(),
            note: c[7].clone(),
        });
    }
    out
}

/// Steps done, failed and skipped, each flow step counted once by its best
/// result (a retried row that then passed is done; a report row written
/// twice is one step).
fn tally(rows: &[LedgerRow]) -> (usize, usize, usize, Vec<String>) {
    let mut best: Vec<(String, u8)> = Vec::new();
    for r in rows {
        let rank = match r.result.as_str() {
            "done" => 3,
            "skipped" => 2,
            "failed" => 1,
            _ => 0,
        };
        match best.iter_mut().find(|(id, _)| *id == r.step) {
            Some(b) => b.1 = b.1.max(rank),
            None => best.push((r.step.clone(), rank)),
        }
    }
    let count = |k| best.iter().filter(|(_, r)| *r == k).count();
    let (d, f, s) = (count(3), count(1), count(2));
    let ids = best.into_iter().map(|(id, _)| id).collect();
    (d, f, s, ids)
}

/// Does a ledger id belong to a template row id (`S1-<source>` and `S1-logs`)?
fn matches_template(template: &str, id: &str) -> bool {
    match template.find('<') {
        None => template == id,
        Some(i) => id.starts_with(&template[..i]) && id.len() > i,
    }
}

/// The rows the flow will have (an `each` row counted once per item seen in
/// the ledger, at least once), and which are already recorded.
fn expected(steps: &[Step], seen: &[String]) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    for s in steps {
        if s.id.contains('<') {
            let hits: Vec<&String> = seen.iter().filter(|x| matches_template(&s.id, x)).collect();
            if hits.is_empty() {
                out.push((s.id.clone(), s.label.clone(), false));
            }
            for x in hits {
                out.push((x.clone(), s.label.clone(), true));
            }
        } else {
            out.push((s.id.clone(), s.label.clone(), seen.contains(&s.id)));
        }
    }
    out
}

/// The `Result:` line and the flow's verdict from `REPORT.md`.
fn report_lines(text: &str) -> (Option<String>, Option<String>) {
    let result = text
        .lines()
        .rev()
        .find(|l| l.starts_with("Result:"))
        .map(|l| l.trim().to_string());
    let verdict = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("- Verdict of the flow:"))
        .map(|v| v.trim().trim_end_matches('.').to_string())
        .filter(|v| !v.is_empty() && v != "none");
    (result, verdict)
}

/// `RUN`, `SKIP` and `DEPENDS` rows of a dry run's `PLAN.md`.
fn plan_counts(text: &str) -> Value {
    let (mut run, mut skip, mut dep) = (0, 0, 0);
    for l in text.lines() {
        let c: Vec<&str> = l
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        match c.last().copied().unwrap_or("") {
            r if r.starts_with("RUN") => run += 1,
            r if r.starts_with("SKIP") => skip += 1,
            r if r.starts_with("DEPENDS") => dep += 1,
            _ => {}
        }
    }
    json!({ "run": run, "skip": skip, "depends": dep })
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// What a run folder holds, read with caps. Never fails: what cannot be read
/// becomes a problem.
struct RunFiles {
    id: String,
    dir: PathBuf,
    state: Option<Value>,
    ledger: Vec<LedgerRow>,
    report: Option<String>,
    has_handover: bool,
    has_plan: bool,
    open_step: Option<String>,
    modified: u64,
    state_mtime: u64,
    problems: Vec<String>,
}

fn read_run(target: &Path, id: &str) -> ApiResult<RunFiles> {
    let dir = api_util::confined(target, &format!("{}/{}", TOP, id), &[TOP])?;
    if !dir.is_dir() {
        return Err(bad(format!("{} is not a run folder", id)));
    }
    let mut problems = Vec::new();
    let (files, _) = api_util::walk(target, &format!("{}/{}", TOP, id), |_| true, 2000)?;
    let modified = files.iter().map(|f| f.modified).max().unwrap_or(0);
    let file = |name: &str| -> Option<PathBuf> {
        api_util::confined_file(target, &format!("{}/{}/{}", TOP, id, name), &[TOP]).ok()
    };
    let mut state_mtime = 0;
    let state = match file("state.json") {
        None if std::fs::symlink_metadata(dir.join("state.json")).is_ok() => {
            problems.push(
                "state.json was not read: it is not a plain file inside the run folder".to_string(),
            );
            None
        }
        None => {
            problems.push("no state.json: the run folder is half-written (the run was cut off during its first step)".to_string());
            None
        }
        Some(p) => {
            state_mtime = crate::deck::discover::mtime(&p);
            match api_util::read_text(&p, STATE_CAP) {
                Err(e) => {
                    problems.push(format!("state.json could not be read: {}", e.1));
                    None
                }
                Ok(t) => match serde_json::from_str::<Value>(&t) {
                    Ok(v) if v.is_object() => Some(v),
                    Ok(_) => {
                        problems.push("state.json is not a JSON object".to_string());
                        None
                    }
                    Err(e) => {
                        problems.push(format!("state.json is not valid JSON ({})", e));
                        None
                    }
                },
            }
        }
    };
    let ledger = match file("steps.md") {
        None => {
            problems.push("no steps.md (the ledger)".to_string());
            Vec::new()
        }
        Some(p) => match api_util::read_head(&p, LEDGER_CAP) {
            Ok((t, cut)) => {
                if cut {
                    problems
                        .push("steps.md is larger than 2 MB; only its start is shown".to_string());
                }
                parse_ledger(&t)
            }
            Err(e) => {
                problems.push(format!("steps.md could not be read: {}", e.1));
                Vec::new()
            }
        },
    };
    let report =
        file("REPORT.md").and_then(|p| api_util::read_head(&p, TEXT_CAP).ok().map(|x| x.0));
    let open_step = file("open_step")
        .and_then(|p| api_util::read_head(&p, 4096).ok())
        .map(|x| x.0.trim().to_string())
        .filter(|x| !x.is_empty());
    Ok(RunFiles {
        id: id.to_string(),
        has_handover: file("HANDOVER.md").is_some(),
        has_plan: file("PLAN.md").is_some(),
        dir,
        state,
        ledger,
        report,
        open_step,
        modified,
        state_mtime,
        problems,
    })
}

/// The summary the runs list and the run view share.
fn summary(r: &RunFiles, flows: &[Flow]) -> Value {
    let st = r.state.clone().unwrap_or(Value::Null);
    let status = s(&st, "status");
    let (done, failed, skipped, seen) = tally(&r.ledger);
    let flow = s(&st, "flow");
    let total = flows
        .iter()
        .find(|f| f.id == flow)
        .map(|f| expected(&f.steps, &seen).len())
        .unwrap_or(0)
        .max(seen.len());
    let (result, rverdict) = r
        .report
        .as_deref()
        .map(report_lines)
        .unwrap_or((None, None));
    let verdict = Some(s(&st, "verdict"))
        .filter(|v| !v.is_empty())
        .or(rverdict);
    let open = r.open_step.as_ref().map(|o| {
        let p: Vec<&str> = o.splitn(3, '|').collect();
        json!({ "n": p.first().copied().unwrap_or(""), "step": p.get(1).copied().unwrap_or(""), "what": p.get(2).copied().unwrap_or("") })
    });
    let live =
        status == "running" && crate::deck::runs::now().saturating_sub(r.modified) <= LIVE_SECS;
    json!({
        "id": r.id,
        "request": s(&st, "request"),
        "flow": flow,
        "flow_source": s(&st, "flow_source"),
        "status": if r.state.is_some() { status } else { "unknown".to_string() },
        "ask": s(&st, "ask"),
        "dry_run": st.get("dry_run").and_then(Value::as_bool).unwrap_or(false),
        "source": s(&st, "source"),
        "started": s(&st, "started_utc"),
        "ended": s(&st, "ended_utc"),
        "done": done, "failed": failed, "skipped": skipped,
        "recorded": seen.len(), "total": total,
        "has_report": r.report.is_some(), "has_handover": r.has_handover, "has_plan": r.has_plan,
        "result": result, "verdict": verdict,
        "open_step": open, "modified": r.modified, "live": live,
        "problems": r.problems,
    })
}

/// The run folders of a target (names only), newest first by name (run ids
/// start with the UTC date and time), at most [`RUNS_CAP`].
fn run_ids(target: &Path) -> ApiResult<(Vec<String>, bool)> {
    let top = match api_util::confined(target, TOP, &[TOP]) {
        Ok(p) => p,
        Err(e) if e.0 == axum::http::StatusCode::NOT_FOUND => return Ok((vec![], false)),
        Err(e) => return Err(e),
    };
    let mut ids: Vec<String> = std::fs::read_dir(&top)
        .map_err(|e| api_util::internal(e.to_string()))?
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| valid_id(n))
        .collect();
    ids.sort_by(|a, b| b.cmp(a));
    let cut = ids.len() > RUNS_CAP;
    ids.truncate(RUNS_CAP);
    Ok((ids, cut))
}

/// The run `sh-autopilot resume` would pick: the newest `state.json` (by
/// time, as its `ls -t` does) whose status is running or stopped.
fn resume_pick(runs: &[RunFiles]) -> Option<String> {
    runs.iter()
        .filter(|r| {
            r.state
                .as_ref()
                .map(|v| matches!(s(v, "status").as_str(), "running" | "stopped"))
                .unwrap_or(false)
        })
        .max_by(|a, b| a.state_mtime.cmp(&b.state_mtime).then(a.id.cmp(&b.id)))
        .map(|r| r.id.clone())
}

/// The flows when the skills folder is there (for the progress totals); none otherwise.
fn flows_quiet(app: &App) -> Vec<Flow> {
    skills_dir(app)
        .and_then(|sk| api_util::read_text(&flows_md(&sk), TEXT_CAP).ok())
        .and_then(|t| parse_flows(&t).ok())
        .unwrap_or_default()
}

#[derive(Deserialize)]
struct RunsQ {
    h: Option<String>,
    #[serde(default)]
    target: usize,
}

/// `GET /api/autopilot/runs?target=`: the runs of a target, newest first.
async fn runs(State(app): State<Arc<App>>, Query(q): Query<RunsQ>) -> ApiResult<Json<Value>> {
    let target = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    let flows = flows_quiet(&app);
    api_util::blocking(move || {
        let (ids, cut) = run_ids(&target)?;
        let all: Vec<RunFiles> = ids
            .iter()
            .filter_map(|id| read_run(&target, id).ok())
            .collect();
        let pick = resume_pick(&all);
        let list: Vec<Value> = all.iter().map(|r| summary(r, &flows)).collect();
        Ok(Json(json!({
            "target": target.display().to_string(),
            "runs": list, "cut": cut, "cap": RUNS_CAP, "resume_pick": pick,
        })))
    })
    .await
}

// ---- links ---------------------------------------------------------------------------

/// Resolves the paths a run mentions to something the page can open.
struct Linker {
    target: PathBuf,
    /// Strings that name the target folder in the run's files (its canonical
    /// path, and the work folder the state recorded), `/` separated.
    aliases: Vec<String>,
    /// Review run folders of the harness: key and canonical folder.
    runs: Vec<(String, PathBuf)>,
}

impl Linker {
    fn new(target: &Path, state: Option<&Value>, runs: Vec<(String, PathBuf)>) -> Linker {
        let norm = |x: &str| x.replace('\\', "/").trim_end_matches('/').to_string();
        let mut aliases = vec![norm(&target.display().to_string())];
        if let Some(st) = state {
            for k in ["work_dir", "target"] {
                let a = norm(&s(st, k));
                if !a.is_empty() && !aliases.contains(&a) {
                    aliases.push(a);
                }
            }
        }
        Linker {
            target: target.to_path_buf(),
            aliases,
            runs: runs
                .into_iter()
                .filter_map(|(k, d)| std::fs::canonicalize(&d).ok().map(|c| (k, c)))
                .collect(),
        }
    }

    /// One word: `{text, kind}` with kind `report` (`rel`), `run` (`key`,
    /// `rel`), `file` (`rel`: inside the target, not openable here) or `text`.
    fn link(&self, word: &str) -> Value {
        let text = word.to_string();
        let p = word
            .trim_matches(|c: char| "()[]{},;'\"`".contains(c))
            .trim_end_matches(['.', ':']);
        let p = p.replace('\\', "/");
        if p.is_empty() || !(p.contains('/') || p.ends_with(".md")) {
            return json!({ "text": text, "kind": "text" });
        }
        let abs = p.starts_with('/') || p.get(1..3) == Some(":/");
        let rel = if abs {
            match self
                .aliases
                .iter()
                .find_map(|a| p.strip_prefix(&format!("{}/", a)))
            {
                Some(r) => r.to_string(),
                None => return json!({ "text": text, "kind": "text" }),
            }
        } else {
            p.trim_start_matches("./").to_string()
        };
        let Ok(c) = api_util::confined(&self.target, &rel, &[]) else {
            return json!({ "text": text, "kind": "text" });
        };
        let rel = api_util::rel_path(&self.target, &c);
        if let Some((key, _)) = self.runs.iter().find(|(_, d)| c.starts_with(d)) {
            return json!({ "text": text, "kind": "run", "key": key, "rel": rel });
        }
        let first = rel.split('/').next().unwrap_or("");
        let md = rel.ends_with(".md") || rel.ends_with(".markdown");
        if c.is_file()
            && md
            && (REPORT_TOPS.contains(&first) || rel.starts_with("detections/coverage/"))
        {
            return json!({ "text": text, "kind": "report", "rel": rel });
        }
        json!({ "text": text, "kind": "file", "rel": rel })
    }

    fn words(&self, s: &str) -> Vec<Value> {
        s.split_whitespace().map(|w| self.link(w)).collect()
    }
}

#[derive(Deserialize)]
struct RunQ {
    h: Option<String>,
    #[serde(default)]
    target: usize,
    #[serde(default)]
    id: String,
}

fn text_of(dir: &Path, name: &str) -> Value {
    let p = dir.join(name);
    if !p.is_file() {
        return Value::Null;
    }
    match api_util::read_head(&p, TEXT_CAP) {
        Ok((t, cut)) => {
            json!({ "text": t, "cut": cut, "modified": crate::deck::discover::mtime(&p) })
        }
        Err(e) => json!({ "text": "", "cut": false, "error": e.1 }),
    }
}

/// `GET /api/autopilot/run?target=&id=`: one run in full.
async fn run(State(app): State<Arc<App>>, Query(q): Query<RunQ>) -> ApiResult<Json<Value>> {
    check_id(&q.id)?;
    let (harness, _) = api_util::targets(&app, q.h.as_deref())?;
    let target = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    let flows = flows_quiet(&app);
    api_util::blocking(move || {
        let r = read_run(&target, &q.id).map_err(|e| {
            if e.0 == axum::http::StatusCode::NOT_FOUND {
                not_found(format!("no run {} under autopilot/ of this target", q.id))
            } else {
                e
            }
        })?;
        // Whether `resume` would pick this run: only the newest running or stopped one.
        let (ids, _) = run_ids(&target)?;
        let all: Vec<RunFiles> = ids
            .iter()
            .filter_map(|id| read_run(&target, id).ok())
            .collect();
        let pick = resume_pick(&all);
        let mut sum = summary(&r, &flows);
        let status = sum["status"].as_str().unwrap_or("").to_string();
        let resume = if !matches!(status.as_str(), "running" | "stopped") {
            json!({ "allowed": false, "why": match status.as_str() {
                "dry-run" => "A dry run only prints a plan; it is not resumed. Start the same request without dry run to run it.".to_string(),
                "unknown" => "This run has no readable state.json, so resume cannot pick it.".to_string(),
                st => format!("The run is {}: it is finished and is not resumed. Start a new run instead.", st),
            }})
        } else if pick.as_deref() != Some(r.id.as_str()) {
            json!({ "allowed": false, "why": format!(
                "Resume continues the newest run whose status is running or stopped, and that is {} in this target, not this one.",
                pick.unwrap_or_default()) })
        } else {
            json!({ "allowed": true, "why": "" })
        };

        let linker = Linker::new(&target, r.state.as_ref(), crate::deck::runs::run_dirs(&harness));
        let ledger: Vec<Value> = r
            .ledger
            .iter()
            .map(|x| {
                json!({
                    "n": x.n, "step": x.step, "what": x.what, "started": x.started, "ended": x.ended,
                    "result": x.result, "evidence": linker.words(&x.evidence), "evidence_text": x.evidence,
                    "note": x.note,
                })
            })
            .collect();
        let (_, _, _, seen) = tally(&r.ledger);
        let flow = flows.iter().find(|f| f.id == sum["flow"].as_str().unwrap_or(""));
        let exp: Vec<Value> = flow
            .map(|f| expected(&f.steps, &seen))
            .unwrap_or_default()
            .into_iter()
            .map(|(id, label, rec)| json!({ "id": id, "what": label, "recorded": rec }))
            .collect();
        let verdicts: Vec<Value> = r
            .dir
            .join("verdicts.txt")
            .is_file()
            .then(|| api_util::read_head(&r.dir.join("verdicts.txt"), TEXT_CAP).ok())
            .flatten()
            .map(|(t, _)| {
                t.lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| {
                        let p: Vec<&str> = l.splitn(3, '|').collect();
                        json!({
                            "kind": p.first().copied().unwrap_or(""),
                            "file": linker.link(p.get(1).copied().unwrap_or("")),
                            "verdict": p.get(2).copied().unwrap_or(""),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut paths = Vec::new();
        if let Some(st) = r.state.as_ref() {
            for (label, v) in [
                ("Triage report", s(st, "triage_file")),
                ("Incident folder", s(st, "incident_dir")),
                ("Hunt report", s(st, "hunt_file")),
                ("Purple team folder", s(st, "purple_dir")),
                ("PR review folder", s(st, "pr_dir")),
                (
                    "Review run",
                    st.pointer("/review/run_dir")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                ),
            ] {
                if !v.is_empty() {
                    paths.push(json!({ "label": label, "link": linker.link(&v) }));
                }
            }
        }
        let (files, files_cut) = api_util::walk(&target, &format!("{}/{}", TOP, r.id), |_| true, 500)?;
        let files: Vec<Value> = files
            .iter()
            .map(|f| json!({ "rel": f.rel, "size": f.size, "modified": f.modified, "link": linker.link(&f.rel) }))
            .collect();
        let plan = text_of(&r.dir, "PLAN.md");
        if let Some(t) = plan.get("text").and_then(Value::as_str) {
            sum["plan_counts"] = plan_counts(t);
        }
        sum["target"] = json!(target.display().to_string());
        sum["dir"] = json!(format!("{}/{}", TOP, r.id));
        sum["state"] = r.state.clone().unwrap_or(Value::Null);
        sum["ledger"] = json!(ledger);
        sum["expected"] = json!(exp);
        sum["plan"] = plan;
        sum["report"] = text_of(&r.dir, "REPORT.md");
        sum["handover"] = text_of(&r.dir, "HANDOVER.md");
        sum["verdicts"] = json!(verdicts);
        sum["paths"] = json!(paths);
        sum["files"] = json!(files);
        sum["files_cut"] = json!(files_cut);
        sum["resume"] = resume;
        Ok(Json(sum))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, HeaderMap, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const AUTH: (&str, &str) = ("authorization", "Bearer 0123456789abcdef0123456789abcdef");

    fn real_flows() -> String {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("plugins")
            .join("indra")
            .join("skills")
            .join("sh-autopilot")
            .join("references")
            .join("flows.md");
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))
    }

    #[test]
    fn parses_the_real_flows_file() {
        let flows = parse_flows(&real_flows()).unwrap();
        let ids: Vec<&str> = flows.iter().map(|f| f.id.as_str()).collect();
        // The flows the skill documents; more may be added, none may vanish unnoticed.
        for want in [
            "everything",
            "review",
            "pr",
            "threat-model",
            "fix",
            "retest",
            "harden",
            "shift",
            "alert",
            "incident",
            "rules",
            "coverage",
            "hunt",
            "purple",
        ] {
            assert!(ids.contains(&want), "flow {} missing from {:?}", want, ids);
        }
        for f in &flows {
            assert!(!f.steps.is_empty(), "{} has no steps", f.id);
            assert!(!f.meaning.is_empty(), "{} has no meaning", f.id);
            assert_eq!(
                f.steps.last().unwrap().kind,
                "report",
                "{} ends with the report",
                f.id
            );
            for s in &f.steps {
                assert!(
                    matches!(s.kind.as_str(), "skill" | "cmd" | "gate" | "report"),
                    "{} {}: kind {}",
                    f.id,
                    s.id,
                    s.kind
                );
                assert!(
                    matches!(s.on_failure.as_str(), "retry" | "skip" | "stop"),
                    "{} {}: on failure {}",
                    f.id,
                    s.id,
                    s.on_failure
                );
                assert!(!s.only_if.is_empty(), "{} {}", f.id, s.id);
            }
            // Every flow but `everything` is picked by some words.
            if f.id != "everything" {
                assert!(!f.words.is_empty(), "{} has no words", f.id);
            }
        }
        let get = |id: &str| flows.iter().find(|f| f.id == id).unwrap();
        // The meaning from the paragraph under the heading, else from the steps.
        let e = get("everything");
        assert_eq!(e.meaning_from, "flows.md");
        assert_eq!(e.steps[0].id, "E0");
        assert_eq!(e.steps[0].kind, "gate");
        assert_eq!(e.steps[0].label, "gate:G4");
        assert_eq!(e.steps[1].label, "sh-security-review");
        assert_eq!(e.steps[1].on_failure, "retry");
        let e6 = e.steps.iter().find(|s| s.id == "E6-<finding id>").unwrap();
        assert_eq!(e6.each, "fixed");
        assert_eq!(e6.only_if, vec!["FIXED", "INDRA"]);
        assert_eq!(get("review").meaning_from, "steps");
        assert!(get("review").meaning.contains("sh-security-review"));
        // @include rows: alert runs I3 to I7 of incident under GO_INCIDENT.
        let a = get("alert");
        let inc: Vec<&Step> = a.steps.iter().filter(|s| s.from.is_some()).collect();
        assert_eq!(
            inc.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            vec!["I3", "I4", "I5", "I6", "I7"]
        );
        assert!(inc
            .iter()
            .all(|s| s.only_if.last().map(String::as_str) == Some("GO_INCIDENT")));
        assert_eq!(a.steps.last().unwrap().id, "A7");
        assert_eq!(
            get("hunt")
                .steps
                .iter()
                .filter(|s| s.from.is_some())
                .count(),
            7
        );
        assert_eq!(get("shift").steps[0].label, "cmd:s_summary");
        assert!(get("shift").words.contains(&"shift".to_string()));
        // What the flows need, from `downgrades`.
        assert_eq!(get("shift").source, "required");
        assert_eq!(get("hunt").source, "required");
        assert_eq!(get("alert").source, "required");
        assert_eq!(get("incident").source, "optional");
        assert_eq!(get("everything").source, "optional");
        assert_eq!(get("purple").source, "optional");
        assert_eq!(get("harden").source, "none");
        let need = |f: &str, n: &str| get(f).needs.iter().find(|x| x.need == n).cloned();
        assert_eq!(need("review", "source code").unwrap().level, "required");
        assert_eq!(need("pr", "indra").unwrap().level, "required");
        assert_eq!(need("pr", "gh").unwrap().level, "required");
        assert_eq!(need("shift", "jq").unwrap().level, "required");
        assert_eq!(need("purple", "engagement").unwrap().level, "optional");
        assert_eq!(need("fix", "git").unwrap().level, "optional");
        let al = need("alert", "data source").unwrap();
        assert_eq!(al.notes.len(), 2, "{:?}", al.notes);
        assert!(need("harden", "indra").is_none());
        assert!(flows
            .iter()
            .flat_map(|f| f.needs.iter())
            .all(|n| n.need != "other" && !n.notes.iter().any(|x| x.contains('$'))));
    }

    #[test]
    fn flows_parser_names_what_is_missing() {
        assert!(parse_flows("no prelude")
            .unwrap_err()
            .contains("PRELUDE-BEGIN"));
        let t = "#PRELUDE-BEGIN\nx(){ :; }\n#PRELUDE-END\n";
        assert!(parse_flows(t).unwrap_err().contains("FLOWDATA"));
        let t = "#PRELUDE-BEGIN\nflow_data(){ cat <<'FLOWDATA'\na|A1|skill|sh-x\nFLOWDATA\n}\n#PRELUDE-END\n";
        assert!(parse_flows(t).unwrap_err().contains("fields"));
        let t = "#PRELUDE-BEGIN\nflow_data(){ cat <<'FLOWDATA'\na|A1|skill|sh-x|<target>|ALWAYS|out|chk|retry|\na|@include|b|B1|B9|X||||\nFLOWDATA\n}\n#PRELUDE-END\n";
        assert!(parse_flows(t).unwrap_err().contains("no row B1"));
        let t = "#PRELUDE-BEGIN\nflow_data(){ cat <<'FLOWDATA'\na|A1|skill|sh-x|<target>|ALWAYS|out|chk|retry|\na|A2|report|write_report||ALWAYS|r|c|stop|\nFLOWDATA\n}\n#PRELUDE-END\n### Flow `a`\n\nDo a.\nStill a.\n\n| Id |\n";
        let f = parse_flows(t).unwrap();
        assert_eq!(
            (f[0].meaning.as_str(), f[0].source.as_str()),
            ("Do a. Still a.", "none")
        );
    }

    #[test]
    fn ask_values_from_the_real_skill() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../plugins/indra/skills/sh-autopilot/SKILL.md");
        let t = std::fs::read_to_string(p).unwrap();
        assert_eq!(
            ask_values(&t),
            (
                vec!["never".into(), "gates".into(), "always".into()],
                "gates".into()
            )
        );
        assert_eq!(ask_values("").1, "gates");
    }

    #[test]
    fn ledger_rows_and_tally() {
        let t = "| N | Flow step | What | Started UTC | Ended UTC | Result | Evidence | Note |\n|---|---|---|---|---|---|---|---|\n\
| 1 | H1 | sh-hardening | a | b | failed |  | first |\n\
| 2 | H1 | sh-hardening | a | b | done | hardening/p.md | second | extra |\n\
| 3 | H2 | report | a | b | done | x |  |\n\
| 4 | H2 | report | a | b | done | x |\n\
| 5 | S1-logs | cmd:s_summary | a | b | skipped |  | INDRA is false |\n\
not a row\n";
        let rows = parse_ledger(t);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[1].note, "second / extra");
        assert_eq!(rows[3].note, "");
        assert_eq!(rows[1].evidence, "hardening/p.md");
        let (d, f, s, seen) = tally(&rows);
        assert_eq!((d, f, s), (2, 0, 1));
        assert_eq!(seen, vec!["H1", "H2", "S1-logs"]);
        assert!(matches_template("S1-<source>", "S1-logs"));
        assert!(!matches_template("S1-<source>", "S1b-logs"));
        assert!(!matches_template("E10-<rule name>", "E10b-x"));
        assert_eq!(
            report_lines("x\n- Verdict of the flow: malicious\nResult: verdict malicious.\n"),
            (
                Some("Result: verdict malicious.".into()),
                Some("malicious".into())
            )
        );
        assert_eq!(report_lines("- Verdict of the flow: none\n"), (None, None));
        assert_eq!(
            plan_counts("| step | a | b | result of the test |\n|---|---|---|---|\n| E0 | g | x | SKIP (y) |\n| E1 | s | t | RUN |\n| E3 | s | t | DEPENDS (z) |\n"),
            json!({ "run": 1, "skip": 1, "depends": 1 })
        );
    }

    #[test]
    fn run_ids_are_one_plain_segment() {
        assert!(valid_id("20261202-192531-do-everything"));
        assert!(valid_id("20261202-192531-autox"));
        for bad_id in [
            "", ".", "..", "../x", "a/b", "a\\b", ".hidden", "c:x", "a b", "a\0b",
        ] {
            assert!(!valid_id(bad_id), "{:?}", bad_id);
            assert!(check_id(bad_id).is_err(), "{:?}", bad_id);
        }
        assert_eq!(check_id("a/b").unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(check_id("..").unwrap_err().0, StatusCode::BAD_REQUEST);
    }

    // ---- through the router -------------------------------------------------------------

    fn w(p: &Path, s: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    const LEDGER_HEAD: &str = "| N | Flow step | What | Started UTC | Ended UTC | Result | Evidence | Note |\n|---|---|---|---|---|---|---|---|\n";

    fn state(id: &str, status: &str, flow: &str, work: &str) -> String {
        json!({
            "run_id": id, "status": status, "request": format!("request of {}", id), "flow": flow,
            "flow_source": "keyword", "ask": "gates", "dry_run": status == "dry-run",
            "started_utc": "2026-12-02T19:27:20Z", "ended_utc": "", "work_dir": work, "target": work,
            "source": "logs", "verdict": "", "triage_file": format!("{}/triage/t.md", work),
            "review": { "run_dir": format!("{}/.security-harness/run-1", work) },
        })
        .to_string()
    }

    /// A target with five run folders: finished, failed (complete-with-failures),
    /// dry run, half-written (no state.json), bad JSON; and a stopped one.
    fn fixture(name: &str) -> (Arc<App>, PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("indra-autopilot-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        let t = dir.join("target");
        std::fs::create_dir_all(&t).unwrap();
        let tc = std::fs::canonicalize(&t).unwrap();
        let old = "/elsewhere/old-work";
        let ap = t.join("autopilot");
        // finished: evidence by the old work folder's absolute path and relative paths.
        let a = "20261202-100000-start-my-shift";
        w(
            &ap.join(a).join("state.json"),
            &state(a, "complete", "shift", old),
        );
        w(
            &ap.join(a).join("steps.md"),
            &format!(
                "{}| 1 | S1-logs | cmd:s_summary | a | b | done | S1-logs |  |\n| 2 | S5-logs | sh-log-triage | a | b | done | {}/triage/t.md (verdict benign) |  |\n| 3 | S6-logs | sh-detection-rules | a | b | done | detections/tuning-logs | no change proposed |\n| 4 | S7 | cmd:write_handover | a | b | done | .security-harness/run-1/reports/README.md |  |\n| 5 | S8 | report | a | b | done | {}/autopilot/{}/REPORT.md |  |\n",
                LEDGER_HEAD, old, old, a
            ),
        );
        w(
            &ap.join(a).join("REPORT.md"),
            "# r\n- Verdict of the flow: benign\nResult: verdict benign.\n",
        );
        w(&ap.join(a).join("HANDOVER.md"), "# handover\n");
        w(
            &ap.join(a).join("verdicts.txt"),
            &format!("triage|{}/triage/t.md|benign\n", old),
        );
        w(&t.join("triage/t.md"), "# t\nOverall verdict: benign\n");
        w(
            &t.join("detections/tuning-logs/README.md"),
            "No rule change proposed: x\n",
        );
        w(
            &t.join(".security-harness/run-1/reports/README.md"),
            "# run\n",
        );
        // failed
        let b = "20261202-110000-harden";
        w(
            &ap.join(b).join("state.json"),
            &state(b, "complete-with-failures", "harden", old),
        );
        w(
            &ap.join(b).join("steps.md"),
            &format!("{}| 1 | H1 | sh-hardening | a | b | failed |  | first |\n| 2 | H1 | sh-hardening | a | b | failed |  | second |\n| 3 | H2 | report | a | b | done | x |  |\n", LEDGER_HEAD),
        );
        w(
            &ap.join(b).join("REPORT.md"),
            "# r\nResult: the flow found nothing to report.\n",
        );
        // dry run
        let c = "20261202-120000-do-everything";
        w(
            &ap.join(c).join("state.json"),
            &state(c, "dry-run", "everything", old),
        );
        w(&ap.join(c).join("steps.md"), LEDGER_HEAD);
        w(&ap.join(c).join("PLAN.md"), "| step | a | b | result of the test |\n|---|---|---|---|\n| E1 | s | t | RUN |\n| E3 | s | t | DEPENDS (x) |\n");
        // half-written: no state.json
        let d = "20261202-130000-half";
        w(&ap.join(d).join("marks/0"), "2026-12-02T13:00:00Z\n");
        // bad JSON
        let e = "20261202-140000-broken";
        w(&ap.join(e).join("state.json"), "{\"status\": \"runn");
        w(
            &ap.join(e).join("steps.md"),
            &format!(
                "{}| 1 | A0 | cmd:r_alert_start | a | b | done | A0 |  |\n",
                LEDGER_HEAD
            ),
        );
        // two stopped runs: resume picks the newer state.json
        for (id, when) in [
            ("20261202-150000-stopped-old", 1_000_000_000),
            ("20261202-090000-stopped-new", 2_000_000_000),
        ] {
            w(
                &ap.join(id).join("state.json"),
                &state(id, "stopped", "shift", old),
            );
            w(&ap.join(id).join("steps.md"), LEDGER_HEAD);
            let f = std::fs::File::options()
                .write(true)
                .open(ap.join(id).join("state.json"))
                .unwrap();
            f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(when))
                .unwrap();
        }
        // Not run folders: a file and a hidden folder.
        w(&ap.join("notes.txt"), "x");
        w(&ap.join(".cache/state.json"), "{}");
        w(
            &dir.join("outside/autopilot-secret/state.json"),
            &state("x", "running", "shift", old),
        );

        std::fs::create_dir_all(dir.join("data")).unwrap();
        let mut s = crate::deck::config::load(crate::deck::config::LoadOptions {
            config: None,
            targets: vec![tc.clone()],
            bind: None,
            read_only: false,
            cwd: dir.clone(),
        })
        .unwrap();
        s.data_dir = dir.join("data");
        // The indra harness on this target, whatever the machine has installed.
        let plugin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/indra");
        s.harnesses = vec![crate::deck::config::security_harness_profile(
            &plugin,
            std::slice::from_ref(&tc),
        )];
        let app = App::new(s, TOKEN.into(), true);
        (app, dir, tc)
    }

    async fn call(
        app: &Arc<App>,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, String) {
        let mut b = axum::http::Request::builder().method("GET").uri(uri);
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            b = b.header("host", "127.0.0.1:7878");
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let res = crate::deck::web::router(app.clone())
            .oneshot(b.body(Body::empty()).unwrap())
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

    async fn get_json(app: &Arc<App>, uri: &str) -> Value {
        let (s, _, body) = call(app, uri, &[AUTH]).await;
        assert_eq!(s, StatusCode::OK, "{}: {}", uri, body);
        serde_json::from_str(&body).unwrap()
    }

    #[tokio::test]
    async fn runs_list_and_one_run() {
        let (app, dir, tc) = fixture("runs");
        let v = get_json(&app, "/api/autopilot/runs?target=0").await;
        let ids: Vec<&str> = v["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec![
                "20261202-150000-stopped-old",
                "20261202-140000-broken",
                "20261202-130000-half",
                "20261202-120000-do-everything",
                "20261202-110000-harden",
                "20261202-100000-start-my-shift",
                "20261202-090000-stopped-new",
            ]
        );
        assert_eq!(v["resume_pick"], "20261202-090000-stopped-new");
        let by = |id: &str| {
            v["runs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .unwrap()
                .clone()
        };
        let a = by("20261202-100000-start-my-shift");
        assert_eq!(
            (a["status"].as_str(), a["flow"].as_str()),
            (Some("complete"), Some("shift"))
        );
        assert_eq!(
            (
                a["done"].as_u64(),
                a["failed"].as_u64(),
                a["skipped"].as_u64()
            ),
            (Some(5), Some(0), Some(0))
        );
        assert_eq!(a["has_report"], true);
        assert_eq!(a["has_handover"], true);
        assert_eq!(a["result"], "Result: verdict benign.");
        assert_eq!(a["verdict"], "benign");
        assert_eq!(a["request"], "request of 20261202-100000-start-my-shift");
        assert_eq!(a["total"], 10, "shift with one source has 10 rows");
        let b = by("20261202-110000-harden");
        assert_eq!(
            (b["done"].as_u64(), b["failed"].as_u64()),
            (Some(1), Some(1))
        );
        assert_eq!(b["status"], "complete-with-failures");
        assert_eq!(b["total"], 2);
        let c = by("20261202-120000-do-everything");
        assert_eq!(
            (
                c["status"].as_str(),
                c["dry_run"].as_bool(),
                c["has_plan"].as_bool()
            ),
            (Some("dry-run"), Some(true), Some(true))
        );
        let d = by("20261202-130000-half");
        assert_eq!(d["status"], "unknown");
        assert!(d["problems"][0].as_str().unwrap().contains("no state.json"));
        let e = by("20261202-140000-broken");
        assert_eq!(e["status"], "unknown");
        assert!(e["problems"][0]
            .as_str()
            .unwrap()
            .contains("not valid JSON"));
        assert_eq!(
            e["done"], 1,
            "the ledger is read even when the state is broken"
        );

        // One finished run, with its links resolved.
        let r = get_json(
            &app,
            "/api/autopilot/run?target=0&id=20261202-100000-start-my-shift",
        )
        .await;
        assert_eq!(r["status"], "complete");
        assert_eq!(r["dir"], "autopilot/20261202-100000-start-my-shift");
        assert_eq!(r["resume"]["allowed"], false);
        assert!(r["resume"]["why"].as_str().unwrap().contains("finished"));
        let l = r["ledger"].as_array().unwrap();
        assert_eq!(l.len(), 5);
        assert_eq!(l[0]["evidence"][0]["kind"], "text");
        assert_eq!(
            l[1]["evidence"][0],
            json!({ "text": "/elsewhere/old-work/triage/t.md", "kind": "report", "rel": "triage/t.md" })
        );
        assert_eq!(l[1]["evidence"][1]["kind"], "text");
        assert_eq!(l[2]["evidence"][0]["kind"], "file");
        assert_eq!(l[2]["evidence"][0]["rel"], "detections/tuning-logs");
        assert_eq!(l[3]["evidence"][0]["kind"], "run");
        assert_eq!(l[3]["evidence"][0]["key"], "0:run-1");
        assert_eq!(l[4]["evidence"][0]["kind"], "report");
        assert_eq!(
            l[4]["evidence"][0]["rel"],
            "autopilot/20261202-100000-start-my-shift/REPORT.md"
        );
        assert_eq!(r["verdicts"][0]["verdict"], "benign");
        assert_eq!(r["verdicts"][0]["file"]["rel"], "triage/t.md");
        assert_eq!(
            r["report"]["text"].as_str().unwrap().lines().next(),
            Some("# r")
        );
        assert_eq!(r["handover"]["text"], "# handover\n");
        assert!(r["plan"].is_null());
        let paths = r["paths"].as_array().unwrap();
        assert!(paths
            .iter()
            .any(|p| p["label"] == "Review run" && p["link"]["key"] == "0:run-1"));
        let exp = r["expected"].as_array().unwrap();
        assert_eq!(exp.len(), 10);
        assert!(exp
            .iter()
            .any(|x| x["id"] == "S1-logs" && x["recorded"] == true));
        assert!(
            exp.iter()
                .any(|x| x["id"] == "S2-logs" && x["recorded"] == false)
                || exp.iter().any(|x| x["id"] == "S2-<source>")
        );
        assert!(r["files"].as_array().unwrap().iter().any(|f| f["rel"]
            == "autopilot/20261202-100000-start-my-shift/REPORT.md"
            && f["link"]["kind"] == "report"));

        // Failed, dry run, half-written, broken.
        let r = get_json(
            &app,
            "/api/autopilot/run?target=0&id=20261202-110000-harden",
        )
        .await;
        assert_eq!(
            (r["failed"].as_u64(), r["ledger"].as_array().unwrap().len()),
            (Some(1), 3)
        );
        let r = get_json(
            &app,
            "/api/autopilot/run?target=0&id=20261202-120000-do-everything",
        )
        .await;
        assert!(r["plan"]["text"].as_str().unwrap().contains("| E1 |"));
        assert_eq!(
            r["plan_counts"],
            json!({ "run": 1, "skip": 0, "depends": 1 })
        );
        assert!(r["resume"]["why"].as_str().unwrap().contains("dry run"));
        let r = get_json(&app, "/api/autopilot/run?target=0&id=20261202-130000-half").await;
        assert_eq!(r["status"], "unknown");
        assert!(r["state"].is_null());
        let r = get_json(
            &app,
            "/api/autopilot/run?target=0&id=20261202-140000-broken",
        )
        .await;
        assert_eq!(r["status"], "unknown");
        // Resume: only the run resume would pick.
        let r = get_json(
            &app,
            "/api/autopilot/run?target=0&id=20261202-090000-stopped-new",
        )
        .await;
        assert_eq!(r["resume"]["allowed"], true);
        let r = get_json(
            &app,
            "/api/autopilot/run?target=0&id=20261202-150000-stopped-old",
        )
        .await;
        assert_eq!(r["resume"]["allowed"], false);
        assert!(r["resume"]["why"]
            .as_str()
            .unwrap()
            .contains("20261202-090000-stopped-new"));

        // A target without autopilot/: an empty list.
        std::fs::remove_dir_all(tc.join("autopilot")).unwrap();
        let v = get_json(&app, "/api/autopilot/runs?target=0").await;
        assert_eq!(v["runs"], json!([]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn run_ids_and_confinement() {
        let (app, dir, tc) = fixture("confine");
        let _ = &tc; // used only in the Unix part below
        for (id, want) in [
            ("..", StatusCode::BAD_REQUEST),
            ("../outside", StatusCode::FORBIDDEN),
            ("..%2Foutside", StatusCode::FORBIDDEN),
            ("a%5Cb", StatusCode::FORBIDDEN),
            (".cache", StatusCode::BAD_REQUEST),
            ("", StatusCode::BAD_REQUEST),
            ("c%3Ax", StatusCode::BAD_REQUEST),
            ("20261202-999999-none", StatusCode::NOT_FOUND),
        ] {
            let (s, _, body) = call(
                &app,
                &format!("/api/autopilot/run?target=0&id={}", id),
                &[AUTH],
            )
            .await;
            assert_eq!(s, want, "{}: {}", id, body);
        }
        let (s, _, _) = call(&app, "/api/autopilot/runs?target=7", &[AUTH]).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // A run folder that is a symlink out of the target is neither listed nor read.
            symlink(
                dir.join("outside/autopilot-secret"),
                tc.join("autopilot/20261202-160000-leak"),
            )
            .unwrap();
            let v = get_json(&app, "/api/autopilot/runs?target=0").await;
            assert!(!v["runs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == "20261202-160000-leak"));
            let (s, _, _) = call(
                &app,
                "/api/autopilot/run?target=0&id=20261202-160000-leak",
                &[AUTH],
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            // A state.json linked out of the target is not read.
            let id = "20261202-170000-linked-state";
            std::fs::create_dir_all(tc.join("autopilot").join(id)).unwrap();
            symlink(
                dir.join("outside/autopilot-secret/state.json"),
                tc.join("autopilot").join(id).join("state.json"),
            )
            .unwrap();
            let r = get_json(&app, &format!("/api/autopilot/run?target=0&id={}", id)).await;
            assert_eq!(r["status"], "unknown");
            // Evidence that points out of the target through a link stays text.
            symlink(dir.join("outside"), tc.join("triage/out")).unwrap();
            let l = Linker::new(&tc, None, vec![]);
            assert_eq!(
                l.link("triage/out/autopilot-secret/state.json")["kind"],
                "text"
            );
            assert_eq!(l.link("../outside/x.md")["kind"], "text");
            assert_eq!(l.link("/etc/passwd")["kind"], "text");
            assert_eq!(l.link("triage/t.md")["kind"], "report");
            // The whole autopilot folder linked out: nothing is listed.
            std::fs::rename(tc.join("autopilot"), dir.join("moved")).unwrap();
            symlink(dir.join("moved"), tc.join("autopilot")).unwrap();
            let (s, _, _) = call(&app, "/api/autopilot/runs?target=0", &[AUTH]).await;
            assert_eq!(s, StatusCode::FORBIDDEN);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn flows_endpoint_reads_the_plugin() {
        let (app, dir, _) = fixture("flows");
        // cargo test runs in tools/indra, inside the repository: the plugin is found.
        let v = get_json(&app, "/api/autopilot/flows").await;
        assert_eq!(v["found"], true, "{}", v);
        assert!(v["flows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == "shift"));
        assert_eq!(v["ask_default"], "gates");
        assert!(v["file"]
            .as_str()
            .unwrap()
            .replace('\\', "/")
            .ends_with("sh-autopilot/references/flows.md"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The page APIs answer with a token or a viewer's session only, behind
    /// the loopback Host check; a viewer reads everything here.
    #[tokio::test]
    async fn page_apis_answer_with_a_token_only() {
        let (app, dir, _) = fixture("roles");
        let uris = [
            "/api/autopilot/flows",
            "/api/autopilot/runs?target=0",
            "/api/autopilot/run?target=0&id=20261202-100000-start-my-shift",
        ];
        for uri in uris {
            assert_eq!(call(&app, uri, &[AUTH]).await.0, StatusCode::OK, "{}", uri);
            assert_eq!(
                call(&app, uri, &[]).await.0,
                StatusCode::UNAUTHORIZED,
                "{}",
                uri
            );
            assert_eq!(
                call(&app, uri, &[("authorization", "Bearer wrong")])
                    .await
                    .0,
                StatusCode::UNAUTHORIZED,
                "{}",
                uri
            );
            assert_eq!(
                call(&app, uri, &[AUTH, ("host", "evil.example")]).await.0,
                StatusCode::FORBIDDEN,
                "{}",
                uri
            );
        }
        use crate::deck::users::Role;
        app.users
            .add("vic", Role::Viewer, "vic-pass-12345")
            .unwrap();
        let res = crate::deck::web::router(app.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header("host", "127.0.0.1:7878")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "name": "vic", "password": "vic-pass-12345" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let vic = res.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        for uri in uris {
            let (s, _, body) = call(&app, uri, &[("cookie", vic.as_str())]).await;
            assert_eq!(s, StatusCode::OK, "{}: {}", uri, body);
        }
        // Starting is POST /api/procs, which a viewer may not do; nothing here writes.
        assert_eq!(
            crate::deck::users::needed("POST", "/api/autopilot/run"),
            Role::Operator
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
