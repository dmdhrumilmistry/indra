//! `/api/checks/*`: the API of the Checks page (`ui/pages/checks.js`) and of
//! its panel on the run page.
//!
//! Every endpoint calls the same functions as the command line, so the
//! console and the CLI always agree:
//!
//! | Endpoint | Role | CLI |
//! |---|---|---|
//! | `GET /api/checks/run?h=&key=` | Viewer | `indra review check <run> --json`, plus the CVSS of each finding recomputed |
//! | `POST /api/checks/import` | Operator, refused read-only | `indra review import` |
//! | `POST /api/checks/cvss` | Viewer | `indra review cvss` |
//! | `POST /api/checks/ioc` | Viewer | `indra ioc extract` |
//! | `GET /api/checks/skills?h=` | Viewer | `indra skills lint` and `indra skills check --list` |
//! | `GET /api/checks/reports?h=&target=` | Viewer | the report files `indra skills check` can be pointed at |
//! | `GET /api/checks/report?h=&target=&rel=&skill=&block=` | Viewer | `indra skills check <skill>[:block] <file>` |
//!
//! A run is addressed by its key (`<target index>:<run folder>`, as on the run
//! page) and resolved with the run page's own lookup; a report by a path
//! relative to a target, confined to the folders the skills write to. No
//! filesystem path from the browser is ever used as it is.

use crate::deck::api_util::{self, bad, forbidden, not_found, too_large, ApiResult, App, TargetQ};
use crate::deck::runs;
use crate::skills_check::{self, Block, Kind, Rule};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

/// The most SARIF text one import takes, all files together (20 MB).
pub const IMPORT_MAX_BYTES: usize = 20 << 20;
/// The most SARIF files one import takes.
pub const IMPORT_MAX_FILES: usize = 20;
/// The request body of an import: the SARIF text escaped inside JSON can
/// nearly double, so the body may be larger than the text it carries.
const IMPORT_BODY_LIMIT: usize = 2 * IMPORT_MAX_BYTES + (1 << 20);
/// The most findings whose CVSS the run check recomputes.
const CVSS_MAX: usize = 2000;
/// The most problems one run check returns.
const PROBLEMS_MAX: usize = 2000;
/// The most report files listed for "Check a report".
const REPORTS_MAX: usize = 1000;
/// The longest CVSS vector accepted.
const VECTOR_MAX: usize = 200;

/// The folders of a target the skills write their reports to. "Check a
/// report" reads only below these.
pub const REPORT_FOLDERS: &[&str] = &[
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
    ".security-harness",
];

/// The eight base metrics, in the order a vector lists them.
const METRICS: [&str; 8] = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];

/// This page's routes, merged into the console's router behind its guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/checks/ping", get(ping))
        .route("/api/checks/run", get(run_check))
        .route(
            "/api/checks/import",
            post(import).layer(DefaultBodyLimit::max(IMPORT_BODY_LIMIT)),
        )
        .route("/api/checks/cvss", post(cvss))
        .route("/api/checks/ioc", post(ioc))
        .route("/api/checks/skills", get(skills))
        .route("/api/checks/reports", get(reports))
        .route("/api/checks/report", get(report))
}

/// `GET /api/checks/ping`: the page and its API are wired.
async fn ping(req: Request) -> Json<Value> {
    api_util::ping("checks", &req)
}

// ---- review run check -----------------------------------------------------------------

#[derive(Deserialize)]
struct RunQ {
    h: Option<String>,
    key: String,
}

/// `GET /api/checks/run?h=&key=`: `indra review check` on one run, every
/// stage that has files, with a status per stage and the CVSS of each
/// finding recomputed from its vector.
async fn run_check(State(app): State<Arc<App>>, Query(q): Query<RunQ>) -> ApiResult<Json<Value>> {
    let h = app.harness(q.h.as_deref())?;
    let dir = crate::deck::web::find_run(&app, &h, &q.key)?;
    let key = q.key.clone();
    api_util::blocking(move || check_value(&key, &dir).map(Json)).await
}

/// The run check as the console shows it.
fn check_value(key: &str, dir: &Path) -> ApiResult<Value> {
    let rep =
        crate::review_check::check_run(dir, crate::review_check::Stage::All, None).map_err(bad)?;
    let stages: Vec<Value> = crate::review_check::stage_names()
        .iter()
        .map(|st| {
            let of = |sev: &str| {
                rep.problems
                    .iter()
                    .filter(|p| p.stage == *st && p.severity == sev)
                    .count()
            };
            let (e, w) = (of("error"), of("warning"));
            let status = if rep.not_run.contains(st) {
                "not-run"
            } else if e > 0 {
                "errors"
            } else if w > 0 {
                "warnings"
            } else {
                "ok"
            };
            json!({ "name": st, "status": status, "errors": e, "warnings": w })
        })
        .collect();
    let problems: Vec<Value> = rep
        .problems
        .iter()
        .take(PROBLEMS_MAX)
        .map(|p| {
            json!({ "stage": p.stage, "severity": p.severity, "file": p.file, "id": p.id,
                    "message": p.message })
        })
        .collect();
    let scope: Value = std::fs::read_to_string(dir.join("scope.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    Ok(json!({
        "key": key,
        "name": dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        "run_dir": dir.display().to_string(),
        "mode": scope.get("mode").and_then(Value::as_str),
        "errors": rep.errors(),
        "warnings": rep.warnings(),
        "stages": stages,
        "problems": problems,
        "problems_cut": rep.problems.len() > PROBLEMS_MAX,
        "cvss": cvss_of_findings(dir),
    }))
}

/// Each finding's CVSS recomputed from its vector: `state` is `ok`,
/// `mismatch` (the score is not what the vector gives), `band` (the score is
/// right but the severity is not in its band), `invalid` (the vector does not
/// parse) or `none` (no CVSS given).
fn cvss_of_findings(dir: &Path) -> Value {
    let file = ["verified.jsonl", "findings.jsonl"]
        .into_iter()
        .find(|f| dir.join(f).is_file());
    let Some(file) = file else {
        return json!({ "file": null, "findings": [], "cut": false });
    };
    let text = api_util::read_text(&dir.join(file), 32 << 20).unwrap_or_default();
    let mut out = Vec::new();
    let mut cut = false;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        if !v.is_object() {
            continue;
        }
        if out.len() >= CVSS_MAX {
            cut = true;
            break;
        }
        out.push(cvss_row(&v));
    }
    json!({ "file": file, "findings": out, "cut": cut })
}

fn cvss_row(v: &Value) -> Value {
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    let cv = v.get("cvss").filter(|c| c.is_object());
    let vector = cv.and_then(|c| c.get("vector")).and_then(Value::as_str);
    let given = cv.and_then(|c| c.get("score")).and_then(Value::as_f64);
    let mut row = json!({
        "id": s("id"), "title": s("title"), "severity": s("severity"), "status": s("status"),
        "vector": vector, "given": given,
    });
    let Some(vs) = vector else {
        row["state"] = json!("none");
        return row;
    };
    match crate::cvss::score(vs) {
        Err(e) => {
            row["state"] = json!("invalid");
            row["error"] = json!(e);
        }
        Ok(sc) => {
            let band = crate::cvss::severity(sc.score);
            let want = if band == "none" { "info" } else { band };
            let state = match (given, s("severity")) {
                (None, _) => "mismatch",
                (Some(g), _) if (g - sc.score).abs() > 0.05 => "mismatch",
                (_, Some(sev)) if sev != want => "band",
                _ => "ok",
            };
            row["score"] = json!(sc.score);
            row["band"] = json!(band);
            row["version"] = json!(version_name(sc.version));
            row["state"] = json!(state);
        }
    }
    row
}

fn version_name(v: crate::cvss::Version) -> &'static str {
    match v {
        crate::cvss::Version::V30 => "3.0",
        crate::cvss::Version::V31 => "3.1",
    }
}

// ---- import scanner results ---------------------------------------------------------------

#[derive(Deserialize)]
struct ImportFile {
    name: String,
    text: String,
}

#[derive(Deserialize)]
struct ImportReq {
    h: Option<String>,
    #[serde(default)]
    target: usize,
    files: Vec<ImportFile>,
    run_id: Option<String>,
}

/// A file name to show: its last part, plain, at most 120 characters.
fn shown_name(name: &str, i: usize) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let clean: String = last.chars().filter(|c| !c.is_control()).take(120).collect();
    if clean.is_empty() {
        format!("file-{}.sarif", i + 1)
    } else {
        clean
    }
}

/// `POST /api/checks/import {h, target, files: [{name, text}], run_id?}`:
/// `indra review import` of the SARIF texts into a new run folder under the
/// target. Answers the summary, the new run's folder and, when the harness
/// lists it, its key for the run page.
async fn import(State(app): State<Arc<App>>, Json(r): Json<ImportReq>) -> ApiResult<Json<Value>> {
    api_util::writable(&app)?;
    if r.files.is_empty() {
        return Err(bad("add at least one SARIF file"));
    }
    if r.files.len() > IMPORT_MAX_FILES {
        return Err(bad(format!(
            "{} files: import at most {} at a time",
            r.files.len(),
            IMPORT_MAX_FILES
        )));
    }
    let total: usize = r.files.iter().map(|f| f.text.len()).sum();
    if total > IMPORT_MAX_BYTES {
        return Err(too_large(format!(
            "the files hold {} bytes together; one import takes at most {} MB: import them in parts",
            total,
            IMPORT_MAX_BYTES >> 20
        )));
    }
    let harness = app.harness(r.h.as_deref())?;
    let dir = api_util::target_dir(&app, r.h.as_deref(), r.target)?;
    // The run folder goes in <target>/.security-harness: never through a
    // symlink that leads out of the target.
    let sh = dir.join(".security-harness");
    if std::fs::symlink_metadata(&sh).is_ok() {
        let c = std::fs::canonicalize(&sh).map_err(|e| bad(e.to_string()))?;
        if !c.starts_with(&dir) || !c.is_dir() {
            return Err(forbidden(
                ".security-harness in this target leads out of it: refusing to write there",
            ));
        }
    }
    let inputs: Vec<crate::review_import::SarifInput> = r
        .files
        .into_iter()
        .enumerate()
        .map(|(i, f)| crate::review_import::SarifInput {
            name: shown_name(&f.name, i),
            text: f.text,
        })
        .collect();
    let run_id = r.run_id.filter(|s| !s.trim().is_empty());
    let d = dir.clone();
    let sum = api_util::blocking(move || {
        crate::review_import::import_sarif(&inputs, &d, run_id.as_deref()).map_err(bad)
    })
    .await?;
    let run_dir = PathBuf::from(&sum.run_dir);
    let canon = std::fs::canonicalize(&run_dir).unwrap_or(run_dir.clone());
    let key = runs::run_dirs(&harness).into_iter().find_map(|(k, d)| {
        (std::fs::canonicalize(&d).ok().as_deref() == Some(canon.as_path())).then_some(k)
    });
    Ok(Json(json!({
        "summary": serde_json::to_value(&sum).unwrap_or(Value::Null),
        "run_dir": sum.run_dir,
        "rel": api_util::rel_path(&dir, &canon),
        "key": key,
    })))
}

// ---- CVSS calculator ----------------------------------------------------------------------

#[derive(Deserialize)]
struct CvssReq {
    vector: Option<String>,
    metrics: Option<BTreeMap<String, String>>,
    version: Option<String>,
}

/// `POST /api/checks/cvss {vector}` or `{metrics: {AV: "N", ...}, version}`:
/// the base score and band, as `indra review cvss` computes them. Answers
/// `{ok: true, vector, version, score, band, severity, metrics}`. A vector
/// that does not parse is an answer too, `{ok: false, error}`, whose error
/// names the problem (the calculator shows it as you type); a request that
/// is not a vector or metrics at all is a 400.
async fn cvss(Json(r): Json<CvssReq>) -> ApiResult<Json<Value>> {
    let vector = match (r.vector, r.metrics) {
        (Some(v), _) if !v.trim().is_empty() => v.trim().to_string(),
        (_, Some(m)) => {
            let ver = match r.version.as_deref().unwrap_or("3.1") {
                "3.1" => "3.1",
                "3.0" => "3.0",
                other => {
                    return Err(bad(format!(
                        "version {:?}: use 3.1 or 3.0",
                        crate::findings::clip(other, 10)
                    )))
                }
            };
            if let Some(k) = m.keys().find(|k| !METRICS.contains(&k.as_str())) {
                return Err(bad(format!(
                    "unknown metric {:?}: the base metrics are AV, AC, PR, UI, S, C, I, A",
                    crate::findings::clip(k, 10)
                )));
            }
            let mut v = format!("CVSS:{}", ver);
            for k in METRICS {
                if let Some(x) = m.get(k) {
                    v.push_str(&format!("/{}:{}", k, x));
                }
            }
            v
        }
        _ => return Err(bad("send a vector, or the metrics")),
    };
    if vector.len() > VECTOR_MAX {
        return Err(bad(format!(
            "that is {} characters; a CVSS base vector is under {}",
            vector.len(),
            VECTOR_MAX
        )));
    }
    let sc = match crate::cvss::score(&vector) {
        Ok(sc) => sc,
        Err(e) => return Ok(Json(json!({ "ok": false, "error": e }))),
    };
    // It parsed, so every part is NAME:VALUE with a base metric.
    let parts: BTreeMap<&str, &str> = vector
        .split('/')
        .skip(1)
        .filter_map(|p| p.split_once(':'))
        .collect();
    let ver = version_name(sc.version);
    let mut norm = format!("CVSS:{}", ver);
    for k in METRICS {
        norm.push_str(&format!("/{}:{}", k, parts.get(k).copied().unwrap_or("")));
    }
    let band = crate::cvss::severity(sc.score);
    Ok(Json(json!({
        "ok": true,
        "vector": norm,
        "version": ver,
        "score": sc.score,
        "band": band,
        "severity": if band == "none" { "info" } else { band },
        "metrics": parts,
    })))
}

// ---- indicators ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct IocReq {
    text: String,
    #[serde(default)]
    defang: bool,
}

/// `POST /api/checks/ioc {text, defang}`: the indicators in a text, as
/// `indra ioc extract` finds them. Answers `{indicators: [{type, value,
/// count, note}], by_type, csv}`.
async fn ioc(Json(r): Json<IocReq>) -> ApiResult<Json<Value>> {
    use crate::deck::ioc;
    if r.text.len() > ioc::MAX_TEXT {
        return Err(too_large(format!(
            "the text is {} bytes; at most {} are read here",
            r.text.len(),
            ioc::MAX_TEXT
        )));
    }
    let defang = r.defang;
    api_util::blocking(move || {
        let v = ioc::extract(&r.text);
        let mut by: BTreeMap<&str, usize> = BTreeMap::new();
        for i in &v {
            *by.entry(i.kind.as_str()).or_default() += 1;
        }
        Ok(Json(json!({
            "indicators": v.iter().map(|i| i.to_json(defang)).collect::<Vec<_>>(),
            "by_type": by,
            "csv": ioc::render_extract(&v, false, true, defang),
        })))
    })
    .await
}

// ---- skills ---------------------------------------------------------------------------------

/// The plugin's skills folder, found the way the Tools page finds it: the
/// indra repository this console can see, else a harness root holding the
/// security skills.
pub(crate) fn skills_dir(app: &App) -> Option<PathBuf> {
    let s = app.settings();
    let repo = s
        .harnesses
        .iter()
        .map(|h| h.root.clone())
        .chain(std::env::current_dir().ok())
        .find_map(|p| crate::skills::find_repo(&p));
    if let Some(r) = repo {
        let d = r.join("plugins").join("indra").join("skills");
        if d.is_dir() {
            return Some(d);
        }
    }
    s.harnesses
        .iter()
        .map(|h| h.root.join("skills"))
        .find(|d| d.join("sh-kb-sqli").is_dir() || d.join("sh-security-review").is_dir())
}

static WRITES_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"`([A-Za-z0-9_.<>/ -]+\.md)`").expect("regex"));

/// The report paths a skill's contract names on its `**Writes:**` line, as
/// (literal prefix, literal suffix): `triage/<date>-<topic>.md` is
/// (`triage/`, `.md`). Paths without a folder are left out.
fn writes_of(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for l in text
        .lines()
        .filter(|l| l.trim_start().starts_with("- **Writes:**"))
    {
        for c in WRITES_PATH.captures_iter(l) {
            let p = &c[1];
            let (pre, suf) = match (p.find('<'), p.rfind('>')) {
                (Some(a), Some(b)) if b > a => (&p[..a], &p[b + 1..]),
                // A literal path counts only for a run's reports.
                _ if p.starts_with("reports/") => (p, ""),
                _ => continue,
            };
            if pre.contains('/') && !pre.starts_with('<') {
                out.push((pre.to_string(), suf.to_string()));
            }
        }
    }
    out
}

/// What the Skills tab shows of one skill.
struct SkillInfo {
    name: String,
    text: String,
    blocks: Vec<Block>,
    writes: Vec<(String, String)>,
}

fn load_skills(dir: &Path) -> Vec<(PathBuf, SkillInfo)> {
    let mut files = Vec::new();
    skills_check::skill_files(dir, &mut files);
    files
        .into_iter()
        .filter_map(|f| {
            let text = api_util::read_text(&f, 1 << 20).ok()?;
            let name = f
                .parent()
                .and_then(Path::file_name)
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let blocks = skills_check::parse_blocks(&text);
            let writes = writes_of(&text);
            Some((
                f,
                SkillInfo {
                    name,
                    text,
                    blocks,
                    writes,
                },
            ))
        })
        .collect()
}

/// A rule as `{line, raw, rule, arg}`.
pub(crate) fn rule_parts(raw: &str) -> (String, String) {
    match raw.split_once(':') {
        Some((k, a)) => (k.trim().to_string(), a.trim().to_string()),
        None => (raw.trim().to_string(), String::new()),
    }
}

/// The rule lines of a block (comments and blank lines left out), with their
/// line numbers in the SKILL.md, in the order `compile` reads them.
pub(crate) fn rule_lines(b: &Block) -> Vec<(usize, String)> {
    b.lines
        .iter()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .map(|(n, l)| (*n, l.trim().to_string()))
        .collect()
}

fn block_value(b: &Block) -> Value {
    let errors: Vec<Value> = match skills_check::compile(b) {
        Ok(_) => vec![],
        Err(es) => es
            .into_iter()
            .map(|(n, m)| json!({ "line": n, "message": m }))
            .collect(),
    };
    let rules: Vec<Value> = rule_lines(b)
        .into_iter()
        .map(|(n, raw)| {
            let (rule, arg) = rule_parts(&raw);
            json!({ "line": n, "raw": raw, "rule": rule, "arg": arg })
        })
        .collect();
    json!({ "name": b.name, "line": b.start_line, "rules": rules, "errors": errors })
}

/// `GET /api/checks/skills?h=`: `indra skills lint` of the plugin's skills
/// folder, per skill, and each skill's `output-check` blocks and rules.
async fn skills(State(app): State<Arc<App>>) -> ApiResult<Json<Value>> {
    let Some(dir) = skills_dir(&app) else {
        return Ok(Json(json!({ "dir": null, "skills": [], "problems": 0 })));
    };
    api_util::blocking(move || {
        let list = load_skills(&dir);
        let mut total = 0;
        let skills: Vec<Value> = list
            .iter()
            .map(|(f, s)| {
                let problems: Vec<Value> = skills_check::lint_text(&s.text, &s.name)
                    .into_iter()
                    .map(|(n, m)| json!({ "line": n, "message": m }))
                    .collect();
                total += problems.len();
                json!({
                    "name": s.name,
                    "rel": api_util::rel_path(&dir, f),
                    "problems": problems,
                    "blocks": s.blocks.iter().map(block_value).collect::<Vec<_>>(),
                    "writes": s.writes.iter().map(|(p, x)| format!("{}<...>{}", p, x)).collect::<Vec<_>>(),
                })
            })
            .collect();
        Ok(Json(json!({
            "dir": dir.display().to_string(),
            "skills": skills,
            "problems": total,
        })))
    })
    .await
}

// ---- check a report ---------------------------------------------------------------------------

/// Which skill (and block) most likely wrote `rel`: the skill whose
/// `**Writes:**` path matches it best, and its block named like the file
/// (`timeline.md`: block `timeline`), else its unnamed one.
fn suggest(skills: &[(PathBuf, SkillInfo)], rel: &str) -> Option<(String, String)> {
    // A run's reports are matched without the `.security-harness/<run>/` part.
    let local = match rel.strip_prefix(".security-harness/") {
        Some(r) => r.split_once('/').map(|x| x.1).unwrap_or(r),
        None => rel,
    };
    let mut best: Option<(usize, &SkillInfo)> = None;
    for (_, s) in skills.iter().filter(|(_, s)| !s.blocks.is_empty()) {
        for (pre, suf) in &s.writes {
            let score = if suf.is_empty() {
                if local == pre {
                    pre.len() + 1000
                } else {
                    continue;
                }
            } else if local.starts_with(pre.as_str()) {
                pre.len()
                    + if local.ends_with(suf.as_str()) && local.len() >= pre.len() + suf.len() {
                        suf.len()
                    } else {
                        0
                    }
            } else {
                continue;
            };
            if best.map(|(b, _)| score > b).unwrap_or(true) {
                best = Some((score, s));
            }
        }
    }
    let (_, s) = best?;
    let stem = Path::new(rel)
        .file_stem()
        .map(|x| x.to_string_lossy().into_owned())
        .unwrap_or_default();
    // The top folder names a block too: `playbooks/x.md` is block `playbook`.
    let top = local.split('/').next().unwrap_or("");
    let block = s
        .blocks
        .iter()
        .find(|b| !b.name.is_empty() && b.name == stem)
        .or_else(|| {
            s.blocks.iter().find(|b| {
                !b.name.is_empty() && (top == b.name || top.strip_suffix('s') == Some(&b.name))
            })
        })
        .or_else(|| s.blocks.iter().find(|b| b.name.is_empty()))
        .or_else(|| s.blocks.first())
        .map(|b| b.name.clone())
        .unwrap_or_default();
    Some((s.name.clone(), block))
}

/// Whether a file under the report folders is a report to list: Markdown,
/// not a working file (a name starting with `.`), and in a run only the
/// files under `reports/`.
fn is_report(rel: &str) -> bool {
    if !rel.to_ascii_lowercase().ends_with(".md") {
        return false;
    }
    if rel
        .split('/')
        .any(|p| p.starts_with('.') && p != ".security-harness")
    {
        return false;
    }
    // The hunt log is one line per hunt, not a report.
    if rel == "hunts/LOG.md" {
        return false;
    }
    // An autopilot run's reports are its REPORT.md and HANDOVER.md; the
    // rest of its folder is working state.
    if let Some(r) = rel.strip_prefix("autopilot/") {
        let p: Vec<&str> = r.split('/').collect();
        return p.len() == 2 && (p[1] == "REPORT.md" || p[1] == "HANDOVER.md");
    }
    match rel.strip_prefix(".security-harness/") {
        Some(r) => {
            let p: Vec<&str> = r.split('/').collect();
            p.len() == 3 && p[1] == "reports"
        }
        None => true,
    }
}

/// `GET /api/checks/reports?h=&target=`: the reports under the target's
/// report folders, newest first, each with the skill and block that most
/// likely wrote it.
async fn reports(State(app): State<Arc<App>>, Query(q): Query<TargetQ>) -> ApiResult<Json<Value>> {
    let dir = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    let sk = skills_dir(&app);
    api_util::blocking(move || {
        let skills = sk.as_deref().map(load_skills).unwrap_or_default();
        let mut all = Vec::new();
        let mut cut = false;
        for top in REPORT_FOLDERS {
            let (list, c) = api_util::walk(&dir, top, is_report, REPORTS_MAX)?;
            cut |= c;
            all.extend(list);
        }
        all.sort_by(|a, b| b.modified.cmp(&a.modified).then(a.rel.cmp(&b.rel)));
        if all.len() > REPORTS_MAX {
            all.truncate(REPORTS_MAX);
            cut = true;
        }
        let files: Vec<Value> = all
            .iter()
            .map(|e| {
                let s = suggest(&skills, &e.rel);
                json!({
                    "rel": e.rel, "size": e.size, "modified": e.modified,
                    "skill": s.as_ref().map(|x| x.0.clone()),
                    "block": s.as_ref().map(|x| x.1.clone()),
                })
            })
            .collect();
        let skill_list: Vec<Value> = skills
            .iter()
            .filter(|(_, s)| !s.blocks.is_empty())
            .map(|(_, s)| {
                json!({ "name": s.name, "blocks": s.blocks.iter().map(|b| b.name.clone()).collect::<Vec<_>>() })
            })
            .collect();
        Ok(Json(json!({
            "target": dir.display().to_string(),
            "folders": REPORT_FOLDERS,
            "files": files,
            "cut": cut,
            "skills": skill_list,
            "skills_dir": sk.map(|d| d.display().to_string()),
        })))
    })
    .await
}

#[derive(Deserialize)]
struct ReportQ {
    h: Option<String>,
    #[serde(default)]
    target: usize,
    rel: String,
    skill: String,
    block: Option<String>,
}

/// A skill name as the browser may send it: a folder name, nothing more.
fn skill_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// `GET /api/checks/report?h=&target=&rel=&skill=&block=`: `indra skills
/// check` of one report: every rule of the skill's block, passed or failed
/// with what is missing.
async fn report(State(app): State<Arc<App>>, Query(q): Query<ReportQ>) -> ApiResult<Json<Value>> {
    let dir = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    let file = api_util::confined_file(&dir, &q.rel, REPORT_FOLDERS)?;
    if !skill_name_ok(&q.skill) {
        return Err(bad(
            "a skill is named by its folder name, for example sh-log-triage",
        ));
    }
    let sk = skills_dir(&app).ok_or_else(|| {
        not_found("this console does not see the plugin's skills folder (start it inside a clone of the indra repository)")
    })?;
    let skill_md = sk.join(&q.skill).join("SKILL.md");
    if !skill_md.is_file() {
        return Err(not_found(format!(
            "no skill named {} in {}",
            q.skill,
            sk.display()
        )));
    }
    let rel = q.rel.clone();
    let skill = q.skill.clone();
    let want = q.block.filter(|b| !b.is_empty());
    api_util::blocking(move || {
        let text = api_util::read_text(&skill_md, 1 << 20)?;
        let body = api_util::read_text(&file, api_util::READ_CAP)?;
        let blocks = skills_check::parse_blocks(&text);
        let names: Vec<String> = blocks.iter().map(|b| b.name.clone()).collect();
        if blocks.is_empty() {
            return Err(bad(format!(
                "{} has no output-check block, so there is nothing to check",
                skill
            )));
        }
        let b = match &want {
            Some(w) => blocks
                .iter()
                .find(|b| &b.name == w)
                .ok_or_else(|| bad(format!("{} has no output-check block named {}", skill, w)))?,
            None => blocks.iter().find(|b| b.name.is_empty()).ok_or_else(|| {
                bad(format!(
                    "every output-check block of {} is named: pick one",
                    skill
                ))
            })?,
        };
        let rules: Vec<Rule> = skills_check::compile(b).map_err(|es| {
            bad(format!(
                "the rules of {} do not compile: {}",
                skill,
                es.iter()
                    .map(|(n, m)| format!("line {}: {}", n, m))
                    .collect::<Vec<_>>()
                    .join("; ")
            ))
        })?;
        let lines = rule_lines(b);
        let mut failed = 0;
        let out: Vec<Value> = rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let fail = skills_check::apply(std::slice::from_ref(r), &body);
                failed += usize::from(!fail.is_empty());
                let (rule, arg) = rule_parts(&r.raw);
                json!({
                    "line": lines.get(i).map(|x| x.0),
                    "raw": r.raw, "rule": rule, "arg": arg,
                    "kind": kind_name(&r.kind),
                    "passed": fail.is_empty(),
                    "message": fail.first(),
                })
            })
            .collect();
        Ok(Json(json!({
            "rel": rel,
            "skill": skill,
            "block": b.name,
            "blocks": names,
            "rules": out,
            "failed": failed,
            "passed": out.len() - failed,
            "words": body.split_whitespace().count(),
        })))
    })
    .await
}

pub(crate) fn kind_name(k: &Kind) -> &'static str {
    match k {
        Kind::Heading(_) => "heading",
        Kind::Nonempty(_) => "nonempty",
        Kind::Table(_) => "table",
        Kind::Line(_) => "line",
        Kind::Forbid(_) => "forbid",
        Kind::MinWords(_) => "min-words",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, HeaderMap, Request as HttpRequest, StatusCode};
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const AUTH: (&str, &str) = ("authorization", "Bearer 0123456789abcdef0123456789abcdef");
    static N: AtomicUsize = AtomicUsize::new(0);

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

    fn jl(v: &[Value]) -> String {
        v.iter().map(|x| x.to_string() + "\n").collect()
    }

    const SRC: &str = "import sqlite3\nfrom flask import Flask, request\n\n@app.route('/user')\ndef user():\n    name = request.args.get('name')\n    rows = db.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n    return rows\n";

    fn finding(status: &str) -> Value {
        json!({
            "id": "SH-SQLI-001", "class": "sqli", "title": "SQL built by concatenation",
            "severity": "high", "file": "app/server.py", "line": 7, "confidence": 85,
            "status": status,
            "why_it_matters": "An anonymous request can read every row of the users table.",
            "evidence": "rows = db.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
            "data_flow": [{"file": "app/server.py", "line": 6, "note": "name read from the query"}],
            "payload": "name=x' OR '1'='1",
            "mitigation": "Use a bound parameter."
        })
    }

    fn verified(score: f64) -> Value {
        let mut v = finding("verified");
        v["verification"] = json!({"verdict": "confirmed", "rationale": "No guard between app/server.py:6 and app/server.py:7."});
        v["cvss"] =
            json!({"score": score, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"});
        v["poc"] = json!(
            "curl 'http://localhost:5000/user?name=x%27%20OR%20%271%27=%271' returns every row"
        );
        v["entry_point"] = json!("GET /user");
        v["reachability"] = json!("unauthenticated");
        v
    }

    /// A complete run (the shape review_check's own tests use), with the
    /// given CVSS score on its one verified finding.
    fn write_run(target: &Path, id: &str, score: f64) {
        let r = target.join(".security-harness").join(id);
        let f = |rel: &str, s: &str| w(&r.join(rel), s);
        f(
            "scope.json",
            &json!({"target": target.display().to_string(), "run_id": id, "classes": ["sqli"]})
                .to_string(),
        );
        f("capabilities.json", r#"{"indra": true}"#);
        f(
            "recon.md",
            &"The app is one small Flask file with a user route that queries a database directly. "
                .repeat(3),
        );
        f(
            "codebase-map.json",
            &json!({"stack": {"languages": ["python"]},
              "entry_points": [{"kind": "http-route", "file": "app/server.py", "line": 4, "auth_required": false}],
              "dangerous_sinks": [{"class": "sqli", "file": "app/server.py", "line": 7}]})
            .to_string(),
        );
        f(
            "threat-model.json",
            &json!({"target": "x", "mode": "code", "summary": "s", "actors": [], "assets": [], "elements": [],
              "flows": [], "boundaries": [], "threats": [], "hunt_plan": []})
            .to_string(),
        );
        f("focus-sqli.md", "# focus\nCheck the user route.\n");
        f("findings.jsonl", &jl(&[finding("candidate")]));
        f("attempts.md", &format!("## [sqli] app/server.py - {id} seq 1\n- technique: read the file\n- scope: app/server.py\n- result: found: SH-SQLI-001\n- notes: none\n"));
        f(
            "chains.md",
            "# Chains\n\nNo chains: SH-SQLI-001 stands alone.\n",
        );
        f("verified.jsonl", &jl(&[verified(score)]));
        f(
            "reports/README.md",
            "# Report\n\nSH-SQLI-001 high app/server.py:7\n",
        );
        f(
            "reports/findings.json",
            &json!([{"id": "SH-SQLI-001"}]).to_string(),
        );
        f("reports/results.sarif", r#"{"version":"2.1.0","runs":[]}"#);
        f("reports/report.html", "<h1>Report</h1>");
    }

    const SKILL: &str = "---\nname: sh-demo\ndescription: \"A demo skill. Use when testing.\"\n---\n# Demo\n\n## Contract\n\n- **Writes:** `triage/<date>-<topic>.md` in the current folder.\n\n```output-check\n# a comment\nheading: ## Summary\nnonempty: ## Summary\nline: ^Overall verdict: (benign|suspicious|malicious)$\nforbid: TODO\n```\n";
    const PASS: &str =
        "# Triage\n\n## Summary\n\nNothing bad happened.\n\nOverall verdict: benign\n";
    const FAIL: &str = "# Triage\n\n## Summary\n\nTODO\n";

    fn fixture(read_only: bool) -> Fx {
        let dir = std::env::temp_dir().join(format!(
            "indra-checks-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let target = dir.join("target");
        w(&target.join("app/server.py"), SRC);
        w(&target.join("app/db.py"), "import sqlite3\n\ndef search(term):\n    q = \"SELECT * FROM t WHERE a = '%s'\" % term\n    return conn.execute(q)\n");
        write_run(&target, "run-1", 7.5);
        write_run(&target, "run-2", 8.6);
        w(&target.join("triage/2026-12-13-pass.md"), PASS);
        w(&target.join("triage/2026-12-13-fail.md"), FAIL);
        w(&target.join("triage/.working.md"), "x");
        w(&dir.join("secret.md"), "outside the target");
        // The plugin's skills folder, where the console finds it: a repository root.
        let skills = dir.join("repo/plugins/indra/skills");
        w(&skills.join("sh-demo/SKILL.md"), SKILL);
        w(
            &skills.join("sh-bad/SKILL.md"),
            "---\nname: wrong\ndescription: x\n---\nA dash \u{2014} here.\n\n```output-check\nbogus: x\n```\n",
        );
        let root = std::fs::canonicalize(dir.join("repo")).unwrap();
        let target = std::fs::canonicalize(&target).unwrap();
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
    ) -> (StatusCode, HeaderMap, String) {
        let mut b = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header("host", "127.0.0.1:7878");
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

    async fn post_json(app: &Arc<App>, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, _, b) = call(app, "POST", uri, &[AUTH], Some(body.to_string())).await;
        (
            s,
            serde_json::from_str(&b).unwrap_or_else(|_| json!({ "raw": b })),
        )
    }

    fn sarif() -> String {
        json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Semgrep OSS", "semanticVersion": "1.80.0", "rules": [
                    {"id": "python.sqli", "shortDescription": {"text": "SQL built from a format string"},
                     "properties": {"tags": ["CWE-89: SQL Injection"], "security-severity": "8.1"}}
                ]}},
                "results": [
                    {"ruleId": "python.sqli", "level": "error",
                     "message": {"text": "Detected a formatted string in a SQL statement; use a parameterized query instead."},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 4}}}]},
                    {"ruleId": "python.sqli", "message": {"text": "away"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "../outside.py"}, "region": {"startLine": 1}}}]}
                ]
            }]
        })
        .to_string()
    }

    #[tokio::test]
    async fn the_run_check_gives_a_status_per_stage_and_recomputes_cvss() {
        let fx = fixture(false);
        let (s, v) = get_json(&fx.app, "/api/checks/run?h=t&key=0:run-1").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["errors"], 0, "{v}");
        let st: Vec<(String, String)> = v["stages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    x["name"].as_str().unwrap().to_string(),
                    x["status"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(st.len(), 7);
        assert!(st.iter().all(|(_, s)| s == "ok"), "{st:?}");
        assert_eq!(v["cvss"]["file"], "verified.jsonl");
        assert_eq!(v["cvss"]["findings"][0]["state"], "ok");
        assert_eq!(v["cvss"]["findings"][0]["score"], 7.5);

        // A wrong score: an error in the verify stage, and the CVSS row says what it should be.
        let (s, v) = get_json(&fx.app, "/api/checks/run?h=t&key=0:run-2").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(v["errors"].as_u64().unwrap() >= 1, "{v}");
        let verify = v["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "verify")
            .unwrap()
            .clone();
        assert_eq!(verify["status"], "errors");
        let p = v["problems"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["stage"] == "verify")
            .unwrap();
        assert_eq!(p["id"], "SH-SQLI-001");
        assert!(p["message"].as_str().unwrap().contains("computes to 7.5"));
        let c = &v["cvss"]["findings"][0];
        assert_eq!(
            (
                c["state"].as_str(),
                c["given"].as_f64(),
                c["score"].as_f64()
            ),
            (Some("mismatch"), Some(8.6), Some(7.5))
        );
        assert_eq!(c["band"], "high");

        // A stage without files is "not-run".
        std::fs::remove_file(fx.target.join(".security-harness/run-1/chains.md")).unwrap();
        let (_, v) = get_json(&fx.app, "/api/checks/run?h=t&key=0:run-1").await;
        let chain = v["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "chain")
            .unwrap()
            .clone();
        assert_eq!(chain["status"], "not-run");

        // Runs are found by key only.
        let (s, _) = get_json(&fx.app, "/api/checks/run?h=t&key=0:run-9").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = get_json(&fx.app, "/api/checks/run?h=t&key=../../etc").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = get_json(&fx.app, "/api/checks/run?h=t").await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // The token is required, as everywhere.
        let (s, _, _) = call(&fx.app, "GET", "/api/checks/run?h=t&key=0:run-1", &[], None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn import_writes_a_new_run_and_answers_its_key() {
        let fx = fixture(false);
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "target": 0, "files": [{"name": "C:\\scans\\semgrep.sarif", "text": sarif()}]}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let sum = &v["summary"];
        assert_eq!(sum["imported"], 1, "{v}");
        assert_eq!(sum["skipped"], 1);
        assert_eq!(sum["by_class"]["sqli"], 1);
        assert_eq!(sum["inputs"][0]["file"], "semgrep.sarif");
        let key = v["key"].as_str().unwrap().to_string();
        assert!(key.starts_with("0:run-"), "{key}");
        assert!(v["rel"]
            .as_str()
            .unwrap()
            .starts_with(".security-harness/run-"));
        assert!(Path::new(v["run_dir"].as_str().unwrap())
            .join("findings.jsonl")
            .is_file());
        // The new run passes its checks, through the same endpoint the panel uses.
        let (s, c) = get_json(&fx.app, &format!("/api/checks/run?h=t&key={key}")).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(c["errors"], 0, "{c}");
        assert_eq!(c["mode"], "import");

        // Not SARIF: refused, nothing written.
        let before = std::fs::read_dir(fx.target.join(".security-harness"))
            .unwrap()
            .count();
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "files": [{"name": "x.json", "text": "{\"hello\": 1}"}]}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap().contains("sarif"), "{v}");
        assert_eq!(
            std::fs::read_dir(fx.target.join(".security-harness"))
                .unwrap()
                .count(),
            before
        );
        // No files, too many files, a bad target, a bad run id.
        let (s, _) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "files": []}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let many: Vec<Value> = (0..IMPORT_MAX_FILES + 1)
            .map(|i| json!({"name": format!("{i}.sarif"), "text": "{}"}))
            .collect();
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "files": many}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("at most 20"));
        let (s, _) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "target": 7, "files": [{"name": "a.sarif", "text": sarif()}]}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "run_id": "../../x", "files": [{"name": "a.sarif", "text": sarif()}]}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn import_size_caps_are_enforced() {
        let fx = fixture(false);
        // Over the 20 MB total of SARIF text (inside the body limit): 413 with the cap named.
        let half = "x".repeat(IMPORT_MAX_BYTES / 2 + 1);
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "files": [{"name": "a.sarif", "text": half}, {"name": "b.sarif", "text": half}]}),
        )
        .await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{v}");
        assert!(
            v["error"].as_str().unwrap().contains("at most 20 MB"),
            "{v}"
        );
        // A body over the limit is refused before it is read.
        let big = "x".repeat(IMPORT_BODY_LIMIT + 10);
        let (s, _) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "files": [{"name": "a.sarif", "text": big}]}),
        )
        .await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
        // The indicator extractor has its own cap.
        let (s, _) = post_json(
            &fx.app,
            "/api/checks/ioc",
            json!({"text": "a".repeat(crate::deck::ioc::MAX_TEXT + 1)}),
        )
        .await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn import_is_refused_read_only() {
        let fx = fixture(true);
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "files": [{"name": "a.sarif", "text": sarif()}]}),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        assert!(v["error"].as_str().unwrap().contains("read-only"));
        assert_eq!(
            std::fs::read_dir(fx.target.join(".security-harness"))
                .unwrap()
                .count(),
            2
        );
        // Reading still works read-only.
        let (s, _) = get_json(&fx.app, "/api/checks/run?h=t&key=0:run-1").await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = post_json(
            &fx.app,
            "/api/checks/cvss",
            json!({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn import_never_writes_through_a_symlink_out_of_the_target() {
        let fx = fixture(false);
        let sh = fx.target.join(".security-harness");
        std::fs::rename(&sh, fx.dir.join("moved")).unwrap();
        std::os::unix::fs::symlink(fx.dir.join("moved"), &sh).unwrap();
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/import",
            json!({"h": "t", "files": [{"name": "a.sarif", "text": sarif()}]}),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        assert_eq!(std::fs::read_dir(fx.dir.join("moved")).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn cvss_scores_vectors_and_metrics_and_names_errors() {
        let fx = fixture(false);
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/cvss",
            json!({"vector": " CVSS:3.1/A:H/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H "}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true);
        assert_eq!(v["score"], 9.8);
        assert_eq!(v["band"], "critical");
        assert_eq!(v["version"], "3.1");
        // The vector comes back in the standard order.
        assert_eq!(v["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        assert_eq!(v["metrics"]["AV"], "N");
        // From the pickers.
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/cvss",
            json!({"version": "3.0", "metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(
            (
                v["score"].as_f64(),
                v["band"].as_str(),
                v["version"].as_str()
            ),
            (Some(6.1), Some("medium"), Some("3.0"))
        );
        // No impact: band none, severity info.
        let (_, v) = post_json(
            &fx.app,
            "/api/checks/cvss",
            json!({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}),
        )
        .await;
        assert_eq!(
            (v["band"].as_str(), v["severity"].as_str()),
            (Some("none"), Some("info"))
        );
        // Bad vectors are answered with the problem named.
        for (body, needle) in [
            (json!({"vector": "AV:N/AC:L"}), "wrong prefix"),
            (
                json!({"vector": "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}),
                "invalid value",
            ),
            (
                json!({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"}),
                "missing base metric(s): A",
            ),
            (
                json!({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P"}),
                "only base metrics",
            ),
            (json!({"metrics": {"AV": "N", "AC": "Q"}}), "invalid value"),
        ] {
            let (s, v) = post_json(&fx.app, "/api/checks/cvss", body.clone()).await;
            assert_eq!(s, StatusCode::OK, "{body}");
            assert_eq!(v["ok"], false, "{body}: {v}");
            assert!(v["error"].as_str().unwrap().contains(needle), "{body}: {v}");
            assert!(v.get("score").is_none());
        }
        // Requests that are not a vector at all are refused.
        for (body, needle) in [
            (json!({"metrics": {"AV": "N", "ZZ": "1"}}), "unknown metric"),
            (
                json!({"metrics": {"AV": "N"}, "version": "4.0"}),
                "use 3.1 or 3.0",
            ),
            (json!({}), "send a vector"),
            (
                json!({"vector": format!("CVSS:3.1/{}", "AV:N/".repeat(60))}),
                "characters",
            ),
        ] {
            let (s, v) = post_json(&fx.app, "/api/checks/cvss", body.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
            assert!(v["error"].as_str().unwrap().contains(needle), "{body}: {v}");
        }
    }

    #[tokio::test]
    async fn ioc_extracts_and_defangs() {
        let fx = fixture(false);
        let (s, v) = post_json(
            &fx.app,
            "/api/checks/ioc",
            json!({"text": "beacon to hxxp://evil[.]example/x from 8.8.8.8 and 8.8.8.8", "defang": true}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let list = v["indicators"].as_array().unwrap();
        let ip = list.iter().find(|i| i["type"] == "ip").unwrap();
        assert_eq!(
            (ip["count"].as_u64(), ip["note"].as_str()),
            (Some(2), Some("public"))
        );
        assert!(ip["value"].as_str().unwrap().contains("[.]"));
        let url = list.iter().find(|i| i["type"] == "url").unwrap();
        assert!(url["value"].as_str().unwrap().starts_with("hxxp"));
        assert!(v["csv"]
            .as_str()
            .unwrap()
            .starts_with("type,value,count,note"));
        assert_eq!(v["by_type"]["ip"], 1);
    }

    #[tokio::test]
    async fn viewers_may_use_the_calculators_but_not_import() {
        use crate::deck::users::Role;
        let fx = fixture(false);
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
        let c = [
            ("cookie", vic.as_str()),
            ("origin", "http://127.0.0.1:7878"),
        ];
        let post = |uri: &'static str, body: Value| {
            let app = fx.app.clone();
            async move { call(&app, "POST", uri, &c, Some(body.to_string())).await.0 }
        };
        assert_eq!(
            post(
                "/api/checks/cvss",
                json!({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            post("/api/checks/ioc", json!({"text": "8.8.8.8"})).await,
            StatusCode::OK
        );
        assert_eq!(
            post(
                "/api/checks/import",
                json!({"h": "t", "files": [{"name": "a.sarif", "text": sarif()}]})
            )
            .await,
            StatusCode::FORBIDDEN
        );
        for uri in [
            "/api/checks/run?h=t&key=0:run-1",
            "/api/checks/skills?h=t",
            "/api/checks/reports?h=t&target=0",
            "/api/checks/report?h=t&target=0&rel=triage/2026-12-13-pass.md&skill=sh-demo",
        ] {
            let (s, _, b) = call(&fx.app, "GET", uri, &c, None).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {b}");
        }
        assert_eq!(
            std::fs::read_dir(fx.target.join(".security-harness"))
                .unwrap()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn skills_lint_and_rules() {
        let fx = fixture(false);
        let (s, v) = get_json(&fx.app, "/api/checks/skills?h=t").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(v["dir"].as_str().unwrap().ends_with("skills"));
        let list = v["skills"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        let demo = list.iter().find(|s| s["name"] == "sh-demo").unwrap();
        assert_eq!(demo["problems"].as_array().unwrap().len(), 0, "{demo}");
        let b = &demo["blocks"][0];
        assert_eq!(b["name"], "");
        let rules = b["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 4, "the comment is not a rule");
        assert_eq!(
            (rules[0]["rule"].as_str(), rules[0]["arg"].as_str()),
            (Some("heading"), Some("## Summary"))
        );
        assert_eq!(demo["writes"][0], "triage/<...>.md");
        let bad = list.iter().find(|s| s["name"] == "sh-bad").unwrap();
        let msgs: Vec<&str> = bad["problems"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["message"].as_str().unwrap())
            .collect();
        assert!(
            msgs.iter().any(|m| m.contains("differs from its folder")),
            "{msgs:?}"
        );
        assert!(msgs.iter().any(|m| m.contains("em dash")), "{msgs:?}");
        assert!(
            msgs.iter().any(|m| m.contains("unknown rule 'bogus'")),
            "{msgs:?}"
        );
        assert_eq!(bad["blocks"][0]["errors"].as_array().unwrap().len(), 1);
        assert_eq!(v["problems"].as_u64().unwrap() as usize, msgs.len());
    }

    #[tokio::test]
    async fn reports_are_listed_with_a_suggested_skill_and_checked_rule_by_rule() {
        let fx = fixture(false);
        let (s, v) = get_json(&fx.app, "/api/checks/reports?h=t&target=0").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let files: Vec<&str> = v["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rel"].as_str().unwrap())
            .collect();
        assert!(files.contains(&"triage/2026-12-13-pass.md"), "{files:?}");
        assert!(
            files.contains(&".security-harness/run-1/reports/README.md"),
            "{files:?}"
        );
        // Working files and a run's own state files are not reports.
        assert!(
            !files
                .iter()
                .any(|f| f.contains(".working") || f.ends_with("recon.md")),
            "{files:?}"
        );
        let pass = v["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rel"] == "triage/2026-12-13-pass.md")
            .unwrap();
        assert_eq!(
            (pass["skill"].as_str(), pass["block"].as_str()),
            (Some("sh-demo"), Some(""))
        );
        assert!(v["skills"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "sh-demo" && s["blocks"] == json!([""])));

        let (s, v) = get_json(
            &fx.app,
            "/api/checks/report?h=t&target=0&rel=triage/2026-12-13-pass.md&skill=sh-demo",
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(
            (v["passed"].as_u64(), v["failed"].as_u64()),
            (Some(4), Some(0)),
            "{v}"
        );
        assert_eq!(v["rules"][0]["line"], 13);
        let (s, v) = get_json(
            &fx.app,
            "/api/checks/report?h=t&target=0&rel=triage/2026-12-13-fail.md&skill=sh-demo&block=",
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(
            (v["passed"].as_u64(), v["failed"].as_u64()),
            (Some(2), Some(2)),
            "{v}"
        );
        let failed: Vec<&Value> = v["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["passed"] == false)
            .collect();
        assert_eq!(failed[0]["rule"], "line");
        assert!(failed[0]["message"]
            .as_str()
            .unwrap()
            .starts_with("no line matches"));
        assert_eq!(failed[1]["rule"], "forbid");
        assert!(failed[1]["message"]
            .as_str()
            .unwrap()
            .contains("line 5: \"TODO\""));

        // Confinement: only the report folders of the target, only skills by folder name.
        for (q, want) in [
            ("rel=../secret.md&skill=sh-demo", StatusCode::FORBIDDEN),
            ("rel=app/server.py&skill=sh-demo", StatusCode::FORBIDDEN),
            ("rel=/etc/passwd&skill=sh-demo", StatusCode::FORBIDDEN),
            (
                "rel=triage\\..\\..\\secret.md&skill=sh-demo",
                StatusCode::FORBIDDEN,
            ),
            ("rel=triage/none.md&skill=sh-demo", StatusCode::NOT_FOUND),
            ("rel=triage&skill=sh-demo", StatusCode::BAD_REQUEST),
            (
                "rel=triage/2026-12-13-pass.md&skill=../sh-demo",
                StatusCode::BAD_REQUEST,
            ),
            (
                "rel=triage/2026-12-13-pass.md&skill=sh-none",
                StatusCode::NOT_FOUND,
            ),
            (
                "rel=triage/2026-12-13-pass.md&skill=sh-demo&block=plan",
                StatusCode::BAD_REQUEST,
            ),
            (
                "rel=triage/2026-12-13-pass.md&skill=sh-bad",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (s, v) = get_json(&fx.app, &format!("/api/checks/report?h=t&target=0&{q}")).await;
            assert_eq!(s, want, "{q}: {v}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(fx.dir.join("secret.md"), fx.target.join("triage/link.md"))
                .unwrap();
            let (s, _) = get_json(
                &fx.app,
                "/api/checks/report?h=t&target=0&rel=triage/link.md&skill=sh-demo",
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
        }
    }

    #[test]
    fn writes_paths_and_suggestions() {
        let text = "- **Writes:** `incidents/<date>-<slug>/timeline.md`, `report.md`, `iocs.txt`; for a playbook `playbooks/<scenario>.md`.\n";
        assert_eq!(
            writes_of(text),
            vec![
                ("incidents/".to_string(), "/timeline.md".to_string()),
                ("playbooks/".to_string(), ".md".to_string())
            ]
        );
        assert_eq!(
            writes_of("- **Writes:** `<run dir>/attack-surface.md` and `hunts/LOG.md`, `reports/scanner-triage.md`\n"),
            vec![("reports/scanner-triage.md".to_string(), String::new())]
        );
        let mk = |name: &str, writes: &str, blocks: &str| {
            let text = format!("- **Writes:** {writes}\n{blocks}");
            (
                PathBuf::from(name),
                SkillInfo {
                    name: name.into(),
                    blocks: skills_check::parse_blocks(&text),
                    writes: writes_of(&text),
                    text,
                },
            )
        };
        let skills = vec![
            mk(
                "sh-ir",
                "`incidents/<date>-<slug>/timeline.md`, `playbooks/<s>.md`",
                "```output-check timeline\nheading: # T\n```\n```output-check report\nheading: # R\n```\n```output-check playbook\nheading: # P\n```\n",
            ),
            mk("sh-cve", "`advisories/<id>/response.md`", "```output-check\nheading: # A\n```\n"),
            mk("sh-disc", "`disclosures/<d>/assessment.md`, `advisories/<slug>/advisory.md`", "```output-check assessment\nheading: # A\n```\n```output-check advisory\nheading: # B\n```\n"),
            mk("sh-scan", "`reports/scanner-triage.md`", "```output-check\nheading: # S\n```\n"),
            mk("sh-none", "`triage/<d>.md`", ""),
        ];
        let s = |rel: &str| suggest(&skills, rel).map(|(a, b)| format!("{a}:{b}"));
        assert_eq!(
            s("incidents/2026-x/timeline.md").as_deref(),
            Some("sh-ir:timeline")
        );
        assert_eq!(
            s("incidents/2026-x/report.md").as_deref(),
            Some("sh-ir:report")
        );
        assert_eq!(
            s("playbooks/ransomware.md").as_deref(),
            Some("sh-ir:playbook")
        );
        assert_eq!(
            s("advisories/CVE-1/response.md").as_deref(),
            Some("sh-cve:")
        );
        assert_eq!(
            s("advisories/x/advisory.md").as_deref(),
            Some("sh-disc:advisory")
        );
        assert_eq!(
            s(".security-harness/run-1/reports/scanner-triage.md").as_deref(),
            Some("sh-scan:")
        );
        // A skill without rules is never suggested.
        assert_eq!(s("triage/a.md"), None);
        assert!(
            is_report("triage/a.md") && !is_report("triage/.a.md") && !is_report("triage/a.txt")
        );
        assert!(is_report(".security-harness/run-1/reports/x.md"));
        assert!(!is_report("hunts/LOG.md") && is_report("hunts/2026-12-13-x.md"));
        assert!(is_report("autopilot/run-1/REPORT.md") && is_report("autopilot/run-1/HANDOVER.md"));
        assert!(!is_report("autopilot/run-1/steps.md") && !is_report("autopilot/REPORT.md"));
        assert!(!is_report(".security-harness/run-1/recon.md"));
        assert!(!is_report(".security-harness/memory/a/b.md"));
        assert_eq!(shown_name("C:\\a\\b.sarif", 0), "b.sarif");
        assert_eq!(shown_name("/x/", 2), "file-3.sarif");
    }
}
