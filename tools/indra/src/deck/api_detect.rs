//! `/api/detect/*`: the API of the Detections page (`ui/pages/detections.js`),
//! `indra detect` (src/deck/sigma.rs, src/deck/correlate.rs) on a target's
//! rules folder.
//!
//! Every endpoint takes `?h=&target=&folder=`: a harness target by index and
//! its rules folder (default `detections`). Every path the browser sends is
//! resolved with `api_util::confined*` inside that folder, and only rule
//! files (`.yml`, `.yaml`), their fixtures and `.jsonl` samples are read or
//! written. The rule files are listed without following symlinks.
//!
//! Roles (`users::needed`): Viewer for GET, Operator for anything else.
//!
//! - `GET  /api/detect/rules`: the folder's rules with lint and fixture results (one pass).
//! - `GET  /api/detect/rule?path=&map=`: one rule: its text, lint, failed fixture lines and conversions.
//! - `POST /api/detect/backtest`: a read-only search of a data source. It
//!   answers with log data, so it is a POST: operators only, even though it
//!   changes nothing (a GET under /api/detect would let a viewer read events).
//! - `GET  /api/detect/coverage?want=&engagement=`: ATT&CK coverage, the Navigator
//!   layer, and (operators) what an engagement's detection check saw without a rule.
//! - `GET  /api/detect/noise?path=` (a `.jsonl` in the folder) and
//!   `POST /api/detect/noise` (pasted events, operators): hits per rule.
//! - `POST /api/detect/new`: `detect new` into the folder (operators, not read-only).

use crate::deck::api_util::{self, bad, forbidden, not_found, ApiResult, App};
use crate::deck::sigma;
use axum::extract::{Query, Request, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The rules folder when none is given.
const DEFAULT_FOLDER: &str = "detections";
/// Most bytes of a fixture shown with a rule.
const FIXTURE_SHOW: u64 = 64 << 10;
/// Most bytes of pasted events (the body limit of `POST /api/detect/noise`).
const PASTE_CAP: usize = 4 << 20;

/// This page's routes, merged into the console's router behind its guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/detect/ping", get(ping))
        .route("/api/detect/rules", get(rules))
        .route("/api/detect/rule", get(rule))
        .route("/api/detect/coverage", get(coverage))
        .route("/api/detect/backtest", post(backtest))
        .route(
            "/api/detect/noise",
            get(noise_file)
                .post(noise_paste)
                .layer(axum::extract::DefaultBodyLimit::max(PASTE_CAP + (64 << 10))),
        )
        .route("/api/detect/new", post(new_rule))
}

/// `GET /api/detect/ping`: the page and its API are wired.
async fn ping(req: Request) -> Json<Value> {
    api_util::ping("detect", &req)
}

// ---- the rules folder -----------------------------------------------------------------

/// `?h=&target=&folder=` and what each endpoint adds.
#[derive(Debug, Default, Deserialize)]
struct DetQ {
    h: Option<String>,
    #[serde(default)]
    target: usize,
    folder: Option<String>,
    path: Option<String>,
    map: Option<String>,
    want: Option<String>,
    engagement: Option<String>,
}

/// A target's rules folder.
struct Folder {
    /// The target, canonical.
    target: PathBuf,
    /// The folder relative to the target, `/` separated.
    rel: String,
    /// Its first part: the allowed top folder for `confined`.
    top: String,
    /// The folder, canonical; None when it does not exist yet.
    dir: Option<PathBuf>,
}

/// The folder name the browser sent (default `detections`): relative,
/// no `..`, no hidden parts.
fn folder_rel(f: Option<&str>) -> ApiResult<String> {
    let f = f.map(str::trim).filter(|f| !f.is_empty());
    let f = f.unwrap_or(DEFAULT_FOLDER).replace('\\', "/");
    if f.starts_with('/') || f.contains(':') || f.contains('\0') {
        return Err(forbidden("the rules folder is a folder inside the target"));
    }
    let parts: Vec<&str> = f
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() {
        return Err(bad("name the rules folder (for example detections)"));
    }
    if parts.iter().any(|p| *p == ".." || p.starts_with('.')) {
        return Err(forbidden(
            "the rules folder may not leave the target or be a hidden folder",
        ));
    }
    Ok(parts.join("/"))
}

fn open_folder(app: &App, q: &DetQ) -> ApiResult<Folder> {
    let target = api_util::target_dir(app, q.h.as_deref(), q.target)?;
    folder_in(target, q.folder.as_deref())
}

fn folder_in(target: PathBuf, folder: Option<&str>) -> ApiResult<Folder> {
    let rel = folder_rel(folder)?;
    let top = rel.split('/').next().unwrap_or_default().to_string();
    let dir = match api_util::confined(&target, &rel, &[top.as_str()]) {
        Ok(p) if p.is_dir() => Some(p),
        Ok(_) => return Err(bad(format!("{} is not a folder", rel))),
        Err(e) if e.0 == StatusCode::NOT_FOUND => None,
        Err(e) => return Err(e),
    };
    Ok(Folder {
        target,
        rel,
        top,
        dir,
    })
}

/// What may be read in a rules folder.
fn is_rule(rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    l.ends_with(".yml") || l.ends_with(".yaml")
}

fn is_jsonl(rel: &str) -> bool {
    rel.to_ascii_lowercase().ends_with(".jsonl")
}

fn is_fixture(rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    l.ends_with(".match.jsonl") || l.ends_with(".nomatch.jsonl")
}

fn hidden(rel: &str) -> bool {
    rel.split('/').any(|p| p.starts_with('.'))
}

impl Folder {
    fn need_dir(&self) -> ApiResult<&Path> {
        self.dir.as_deref().ok_or_else(|| {
            not_found(format!(
                "there is no {} folder in this target yet",
                self.rel
            ))
        })
    }

    /// A file the browser named, inside this folder, of a kind `ok` accepts.
    fn file(&self, rel: &str, ok: fn(&str) -> bool, what: &str) -> ApiResult<PathBuf> {
        let dir = self.need_dir()?;
        let clean = rel.replace('\\', "/");
        if !ok(&clean) {
            return Err(forbidden(format!("only {} are read here", what)));
        }
        let p = api_util::confined_file(&self.target, &clean, &[self.top.as_str()])?;
        if !p.starts_with(dir) {
            return Err(forbidden(format!(
                "only files in the {} folder are read here",
                self.rel
            )));
        }
        Ok(p)
    }

    /// The rule files and `.jsonl` files of the folder (no symlinks, no
    /// hidden entries), sorted by path, and whether the list was cut.
    fn list(&self) -> ApiResult<(Vec<api_util::Entry>, bool)> {
        if self.dir.is_none() {
            return Ok((vec![], false));
        }
        let (mut list, cut) = api_util::walk(
            &self.target,
            &self.rel,
            |r| (is_rule(r) || is_jsonl(r)) && !hidden(r),
            api_util::WALK_CAP,
        )?;
        list.sort_by(|a, b| a.rel.cmp(&b.rel));
        Ok((list, cut))
    }

    fn abs(&self, rel: &str) -> PathBuf {
        let mut p = self.target.clone();
        for x in rel.split('/') {
            p.push(x);
        }
        p
    }

    /// A path from `indra detect` output as relative to the target, `/`
    /// separated (labels such as "x.yml (Base rule)" keep their suffix).
    fn rel_of(&self, shown: &str) -> String {
        let base = self.target.display().to_string();
        match shown.strip_prefix(&base) {
            Some(rest) => rest
                .trim_start_matches(['/', '\\'])
                .replace(std::path::MAIN_SEPARATOR, "/"),
            None => shown.to_string(),
        }
    }

    /// Every `path` in rows from `indra detect`, relative to the target.
    fn rel_rows(&self, rows: &mut [Value]) {
        for r in rows {
            if let Some(p) = r.get("path").and_then(Value::as_str) {
                let p = self.rel_of(p);
                r["path"] = json!(p);
            }
        }
    }
}

/// Rule files over the read cap are left out (and said so).
fn rule_entries(list: &[api_util::Entry]) -> (Vec<String>, Vec<Value>) {
    let mut ok = Vec::new();
    let mut skipped = Vec::new();
    for e in list.iter().filter(|e| is_rule(&e.rel)) {
        if e.size > api_util::READ_CAP {
            skipped.push(json!({ "path": e.rel, "why": format!("larger than {} bytes, not read", api_util::READ_CAP) }));
        } else {
            ok.push(e.rel.clone());
        }
    }
    (ok, skipped)
}

/// A field map by name: a built-in one (ecs, wazuh) or none.
fn field_map(name: Option<&str>) -> ApiResult<sigma::FieldMap> {
    match name
        .map(str::trim)
        .filter(|n| !n.is_empty() && *n != "none")
    {
        None => Ok(sigma::FieldMap::new()),
        Some(n) => sigma::builtin_field_map(n).ok_or_else(|| {
            bad(format!(
                "no built-in field map named {:?} (built-in: {})",
                n,
                sigma::builtin_maps()
                    .iter()
                    .map(|m| m.0)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }),
    }
}

fn maps_json() -> Value {
    json!(sigma::builtin_maps()
        .iter()
        .map(|(n, about, fields)| json!({ "name": n, "about": about, "fields": fields }))
        .collect::<Vec<_>>())
}

/// The worst of several fixture statuses (a correlation file has one row
/// per correlation).
fn worst(a: &str, b: &str) -> String {
    let rank = |s: &str| match s {
        "error" => 4,
        "fail" => 3,
        "no fixtures" => 2,
        "pass" => 1,
        _ => 0,
    };
    if rank(b) > rank(a) { b } else { a }.to_string()
}

// ---- GET /api/detect/rules -----------------------------------------------------------

/// Lint and fixtures for the whole folder: (problems per rule, test rows per rule).
type Checked = (
    HashMap<String, Vec<(bool, String)>>,
    HashMap<String, Vec<Value>>,
);

fn check_all(f: &Folder, rels: &[String]) -> Checked {
    let files: Vec<PathBuf> = rels.iter().map(|r| f.abs(r)).collect();
    let mut problems: HashMap<String, Vec<(bool, String)>> = HashMap::new();
    for (p, error, msg) in sigma::lint_files(&files) {
        problems
            .entry(f.rel_of(&p.display().to_string()))
            .or_default()
            .push((error, msg));
    }
    let mut tests: HashMap<String, Vec<Value>> = HashMap::new();
    let mut rows = sigma::fixture_rows(&files, &sigma::FieldMap::new());
    f.rel_rows(&mut rows);
    for r in rows {
        let p = r["path"].as_str().unwrap_or("").to_string();
        tests.entry(p).or_default().push(r);
    }
    (problems, tests)
}

/// `GET /api/detect/rules`: every rule in the folder with its summary, lint
/// counts and messages, and fixture result; the `.jsonl` samples; the
/// built-in field maps.
async fn rules(State(app): State<Arc<App>>, Query(q): Query<DetQ>) -> ApiResult<Json<Value>> {
    let f = open_folder(&app, &q)?;
    api_util::blocking(move || {
        let (list, cut) = f.list()?;
        let (rels, skipped) = rule_entries(&list);
        let (problems, tests) = check_all(&f, &rels);
        let mut totals: BTreeMap<&str, usize> = BTreeMap::new();
        let mut out = Vec::new();
        let by_rel: HashMap<&str, &api_util::Entry> =
            list.iter().map(|e| (e.rel.as_str(), e)).collect();
        for rel in &rels {
            let Some(e) = by_rel.get(rel.as_str()) else {
                continue;
            };
            let text = api_util::read_text(&f.abs(rel), api_util::READ_CAP).unwrap_or_default();
            let mut row = sigma::rule_summary(rel, &text);
            let probs = problems.get(rel).cloned().unwrap_or_default();
            let errors = probs.iter().filter(|p| p.0).count();
            let warnings = probs.len() - errors;
            *totals.entry("errors").or_default() += errors;
            *totals.entry("warnings").or_default() += warnings;
            if errors > 0 {
                *totals.entry("rules_with_errors").or_default() += 1;
            }
            let trows = tests.get(rel).cloned().unwrap_or_default();
            let mut status = String::new();
            let (mut ml, mut nl, mut nf) = (0u64, 0u64, 0usize);
            let mut test_error = String::new();
            for t in &trows {
                status = if status.is_empty() {
                    t["status"].as_str().unwrap_or("").to_string()
                } else {
                    worst(&status, t["status"].as_str().unwrap_or(""))
                };
                ml += t["match_lines"].as_u64().unwrap_or(0);
                nl += t["nomatch_lines"].as_u64().unwrap_or(0);
                nf += t["failures"].as_array().map(Vec::len).unwrap_or(0);
                if let Some(e) = t["error"].as_str() {
                    test_error = e.to_string();
                }
            }
            if status.is_empty() {
                status = "error".into();
            }
            *totals.entry(match status.as_str() {
                "pass" => "pass",
                "fail" => "fail",
                "no fixtures" => "no_fixtures",
                _ => "not_run",
            })
            .or_default() += 1;
            let (mp, np) = sigma::fixture_paths(Path::new(rel));
            let fx = |p: &Path| {
                let r = p.to_string_lossy().replace('\\', "/");
                by_rel.contains_key(r.as_str()).then_some(r)
            };
            row["path"] = json!(rel);
            row["size"] = json!(e.size);
            row["modified"] = json!(e.modified);
            row["errors"] = json!(errors);
            row["warnings"] = json!(warnings);
            row["problems"] = json!(probs
                .iter()
                .map(|(err, m)| json!({ "severity": if *err { "error" } else { "warning" }, "message": m }))
                .collect::<Vec<_>>());
            row["test"] = json!({ "status": status, "match_lines": ml, "nomatch_lines": nl,
                "failures": nf, "error": test_error });
            row["fixtures"] = json!({ "match": fx(&mp), "nomatch": fx(&np) });
            out.push(row);
        }
        let samples: Vec<Value> = list
            .iter()
            .filter(|e| is_jsonl(&e.rel))
            .map(|e| json!({ "path": e.rel, "size": e.size, "modified": e.modified, "fixture": is_fixture(&e.rel) }))
            .collect();
        totals.entry("rules").or_insert(out.len());
        Ok(Json(json!({
            "folder": f.rel,
            "exists": f.dir.is_some(),
            "target": f.target.display().to_string(),
            "rules": out,
            "samples": samples,
            "skipped": skipped,
            "cut": cut,
            "totals": totals,
            "maps": maps_json(),
            "levels": sigma::RULE_LEVELS,
        })))
    })
    .await
}

// ---- GET /api/detect/rule ------------------------------------------------------------

/// A fixture failure ("match line 3 did not fire") with the line it names.
fn failure_detail(msg: &str, texts: &[(&str, Option<&str>)]) -> Value {
    let mut out = json!({ "message": msg });
    let mut it = msg.splitn(3, ' ');
    let (kind, word, num) = (it.next(), it.next(), it.next());
    if let (Some(kind), Some("line"), Some(num)) = (kind, word, num) {
        let n: usize = num
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|d| d.parse().ok())
            .unwrap_or(0);
        if let Some((_, Some(text))) = texts.iter().find(|(k, _)| *k == kind) {
            if n > 0 {
                if let Some(line) = text.lines().nth(n - 1) {
                    let line: String = line.chars().take(2000).collect();
                    out["fixture"] = json!(kind);
                    out["line"] = json!(n);
                    out["event"] = json!(line);
                }
            }
        }
    }
    out
}

/// `GET /api/detect/rule?path=&map=`: one rule file in full: its text and
/// summary, lint messages, fixture result with the lines that failed, the
/// fixtures themselves, and the Lucene and SPL conversions (untested).
async fn rule(State(app): State<Arc<App>>, Query(q): Query<DetQ>) -> ApiResult<Json<Value>> {
    let f = open_folder(&app, &q)?;
    let rel_in = q.path.clone().ok_or_else(|| bad("which rule? (path=)"))?;
    let p = f.file(&rel_in, is_rule, "rule files (.yml, .yaml)")?;
    let map = field_map(q.map.as_deref())?;
    api_util::blocking(move || {
        let rel = api_util::rel_path(&f.target, &p);
        let text = api_util::read_text(&p, api_util::READ_CAP)?;
        let (list, _) = f.list()?;
        let (rels, _) = rule_entries(&list);
        let (problems, tests) = check_all(&f, &rels);
        let mut summary = sigma::rule_summary(&rel, &text);
        summary["path"] = json!(rel);
        let (mp, np) = sigma::fixture_paths(&p);
        let read_fx = |fp: &Path| -> Option<(String, String, bool)> {
            let m = std::fs::symlink_metadata(fp).ok()?;
            if !m.is_file() {
                return None;
            }
            let (t, cut) = api_util::read_head(fp, FIXTURE_SHOW).ok()?;
            Some((api_util::rel_path(&f.target, fp), t, cut))
        };
        let (mfx, nfx) = (read_fx(&mp), read_fx(&np));
        let texts = [
            ("match", mfx.as_ref().map(|x| x.1.as_str())),
            ("nomatch", nfx.as_ref().map(|x| x.1.as_str())),
        ];
        let tests: Vec<Value> = tests
            .get(&rel)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|mut t| {
                let fails: Vec<Value> = t["failures"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|m| failure_detail(m, &texts))
                    .collect();
                t["failures"] = json!(fails);
                t
            })
            .collect();
        let fx_json = |x: &Option<(String, String, bool)>| match x {
            Some((path, text, cut)) => json!({ "path": path, "text": text, "cut": cut }),
            None => Value::Null,
        };
        // Conversions: a rule's own query, or a correlation's base rules.
        let files: Vec<PathBuf> = rels.iter().map(|r| f.abs(r)).collect();
        let mut conv = serde_json::Map::new();
        for (name, t) in [
            ("lucene", sigma::Target::Lucene),
            ("splunk", sigma::Target::Splunk),
        ] {
            let v = match crate::deck::correlate::base_queries(&p, &files, t, &map) {
                Some(base) => {
                    use crate::deck::correlate::BaseQuery;
                    let base: Vec<Value> = base
                        .into_iter()
                        .map(|b| match b {
                            BaseQuery::Query { rule, file, query } => json!({ "rule": rule,
                                "path": api_util::rel_path(&f.target, &file), "query": query }),
                            BaseQuery::CannotConvert { rule, error } => {
                                json!({ "rule": rule, "error": format!("cannot convert: {}", error) })
                            }
                            BaseQuery::CannotLoad { rule, error } => {
                                json!({ "rule": rule, "error": error })
                            }
                        })
                        .collect();
                    json!({ "correlation": true, "note": crate::deck::correlate::NOT_CONVERTED, "base": base })
                }
                None => match sigma::convert_file(&p, t, &map) {
                    Ok((query, notes)) => json!({ "query": query, "notes": notes }),
                    Err(e) => json!({ "error": e }),
                },
            };
            conv.insert(name.to_string(), v);
        }
        Ok(Json(json!({
            "path": rel,
            "text": text,
            "summary": summary,
            "problems": problems.get(&rel).cloned().unwrap_or_default().iter()
                .map(|(e, m)| json!({ "severity": if *e { "error" } else { "warning" }, "message": m }))
                .collect::<Vec<_>>(),
            "tests": tests,
            "fixtures": { "match": fx_json(&mfx), "nomatch": fx_json(&nfx) },
            "conversions": conv,
        })))
    })
    .await
}

// ---- POST /api/detect/backtest ---------------------------------------------------------

#[derive(Debug, Deserialize)]
struct BacktestBody {
    /// One rule file in the folder; none: every rule in it.
    path: Option<String>,
    source: String,
    #[serde(default = "default_since")]
    since: String,
    until: Option<String>,
    map: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_since() -> String {
    "7d".into()
}

fn default_limit() -> usize {
    500
}

/// `POST /api/detect/backtest`: what the rules (or one) would have matched
/// on a data source, read-only: hits per day, top hosts and the newest
/// events. A POST because the answer is log data: the role table gives
/// any non-GET under /api/detect to operators, as /api/soc is for reading.
async fn backtest(
    State(app): State<Arc<App>>,
    Query(q): Query<DetQ>,
    Json(b): Json<BacktestBody>,
) -> ApiResult<Json<Value>> {
    let f = open_folder(&app, &q)?;
    let map = field_map(b.map.as_deref())?;
    let one = match b.path.as_deref().filter(|p| !p.trim().is_empty()) {
        Some(p) => Some(f.file(p, is_rule, "rule files (.yml, .yaml)")?),
        None => None,
    };
    let settings = app.settings();
    if !settings.siem.iter().any(|c| c.name == b.source) {
        return Err(bad(format!(
            "no data source named '{}' (set one up in Settings > MCP & tools)",
            b.source
        )));
    }
    let now = crate::deck::engage::now();
    let from = crate::deck::siem::parse_time(&b.since, now).map_err(bad)?;
    let to = match b.until.as_deref().filter(|u| !u.trim().is_empty()) {
        Some(u) => crate::deck::siem::parse_time(u, now).map_err(bad)?,
        None => now,
    };
    if to <= from {
        return Err(bad("the end must be after the start"));
    }
    api_util::blocking(move || {
        let (list, _) = f.list()?;
        let (rels, _) = rule_entries(&list);
        // Every rule file is loaded (base rules of a correlation are found
        // among them); with one rule asked for, only its rows are kept.
        let files: Vec<PathBuf> = match &one {
            Some(p) => {
                let mut v = vec![p.clone()];
                // A correlation needs its base rules: the rest of the folder.
                v.extend(rels.iter().map(|r| f.abs(r)).filter(|x| x != p));
                v
            }
            None => rels.iter().map(|r| f.abs(r)).collect(),
        };
        if files.is_empty() {
            return Err(not_found(format!("no rule files in {}", f.rel)));
        }
        let start = std::time::Instant::now();
        let bt =
            sigma::backtest(&files, &settings, &b.source, from, to, &map, b.limit).map_err(bad)?;
        let mut v = bt.to_json();
        for k in ["rules", "splunk", "correlations"] {
            if let Some(a) = v.get_mut(k).and_then(Value::as_array_mut) {
                f.rel_rows(a);
                if let Some(p) = &one {
                    let want = api_util::rel_path(&f.target, p);
                    a.retain(|r| {
                        r["path"]
                            .as_str()
                            .map(|x| x == want || x.starts_with(&format!("{} (", want)))
                            .unwrap_or(false)
                    });
                }
            }
        }
        v["one"] = json!(one.as_ref().map(|p| api_util::rel_path(&f.target, p)));
        v["ms"] = json!(start.elapsed().as_millis() as u64);
        Ok(Json(v))
    })
    .await
}

// ---- GET /api/detect/coverage ----------------------------------------------------------

/// `GET /api/detect/coverage?want=T1059,T1110.001&engagement=<id>|all`: the
/// rules' ATT&CK coverage by tactic, the wanted techniques (covered, parent
/// only, missing), the Navigator layer, and for operators the engagements
/// with a detection check and what one saw without a rule (as
/// `/api/engagements/<id>/detections` is for operators).
async fn coverage(
    State(app): State<Arc<App>>,
    Query(q): Query<DetQ>,
    req: Request,
) -> ApiResult<Json<Value>> {
    let f = open_folder(&app, &q)?;
    let wants: Vec<String> = q
        .want
        .as_deref()
        .unwrap_or("")
        .split([',', ' ', '\n', '\t', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let wants = sigma::wanted(&wants).map_err(|e| bad(e.replace("--want ", "")))?;
    let who = crate::deck::web::who(req.extensions());
    let may_see = who.role >= crate::deck::users::Role::Operator;
    // Engagements whose detection check was run, newest first.
    let data_dir = app.settings().data_dir.clone();
    let checks: Vec<(String, String, PathBuf)> = if may_see {
        app.engagements
            .list()
            .into_iter()
            .map(|e| {
                let p = crate::deck::engage::dir_of(&data_dir, &e.spec.id).join("detections.json");
                (e.spec.id, e.spec.name, p)
            })
            .filter(|(_, _, p)| p.is_file())
            .collect()
    } else {
        vec![]
    };
    let pick = q.engagement.clone().filter(|e| !e.is_empty());
    if pick.is_some() && !may_see {
        return Err(forbidden(
            "an engagement's detection check needs the operator role",
        ));
    }
    if let Some(id) = &pick {
        if id != "all" && !checks.iter().any(|c| &c.0 == id) {
            return Err(not_found(format!(
                "no detection check for an engagement {:?}",
                id
            )));
        }
    }
    api_util::blocking(move || {
        let (list, cut) = f.list()?;
        let (rels, mut skipped) = rule_entries(&list);
        let files: Vec<PathBuf> = rels.iter().map(|r| f.abs(r)).collect();
        let cov = sigma::coverage_files(&files, &wants);
        for (p, why) in &cov.skipped {
            skipped.push(json!({ "path": f.rel_of(&p.display().to_string()), "why": why }));
        }
        let mut report = cov.report.clone();
        if let Some(a) = report
            .get_mut("rules_without_technique")
            .and_then(Value::as_array_mut)
        {
            f.rel_rows(a);
        }
        let mut seen = Value::Null;
        if let Some(id) = &pick {
            let mut vals = Vec::new();
            for (eid, _, p) in &checks {
                if id == "all" || eid == id {
                    let t = api_util::read_text(p, api_util::READ_CAP)?;
                    if let Ok(v) = serde_json::from_str::<Value>(&t) {
                        vals.push(v);
                    }
                }
            }
            seen = cov.seen(&vals);
        }
        Ok(Json(json!({
            "folder": f.rel,
            "exists": f.dir.is_some(),
            "report": report,
            "layer": cov.layer,
            "skipped": skipped,
            "cut": cut,
            "engagements": checks.iter().map(|(id, name, _)| json!({ "id": id, "name": name })).collect::<Vec<_>>(),
            "engagements_hidden": !may_see,
            "detections": seen,
        })))
    })
    .await
}

// ---- noise -----------------------------------------------------------------------------

fn noise_of(f: &Folder, text: &str, map: &sigma::FieldMap) -> ApiResult<Value> {
    let (events, skipped_lines) = sigma::read_events(text).map_err(bad)?;
    let (list, _) = f.list()?;
    let (rels, _) = rule_entries(&list);
    if rels.is_empty() {
        return Err(not_found(format!("no rule files in {}", f.rel)));
    }
    let files: Vec<PathBuf> = rels.iter().map(|r| f.abs(r)).collect();
    let (mut rows, mut corr) = sigma::events_rows(&files, map, &events);
    f.rel_rows(&mut rows);
    f.rel_rows(&mut corr);
    Ok(
        json!({ "events": events.len(), "skipped_lines": skipped_lines, "rules": rows, "correlations": corr }),
    )
}

/// `GET /api/detect/noise?path=<x.jsonl>&map=`: every rule over a `.jsonl`
/// sample in the rules folder (`detect test --events`).
async fn noise_file(State(app): State<Arc<App>>, Query(q): Query<DetQ>) -> ApiResult<Json<Value>> {
    let f = open_folder(&app, &q)?;
    let rel = q
        .path
        .clone()
        .ok_or_else(|| bad("which sample? (path=, a .jsonl file)"))?;
    let p = f.file(&rel, is_jsonl, ".jsonl samples")?;
    let map = field_map(q.map.as_deref())?;
    api_util::blocking(move || {
        let text = api_util::read_text(&p, api_util::READ_CAP)?;
        let mut v = noise_of(&f, &text, &map)?;
        v["sample"] = json!(api_util::rel_path(&f.target, &p));
        Ok(Json(v))
    })
    .await
}

#[derive(Debug, Deserialize)]
struct NoiseBody {
    text: String,
    map: Option<String>,
}

/// `POST /api/detect/noise`: every rule over pasted events (JSON lines or
/// one JSON array). Operators: the events are log data.
async fn noise_paste(
    State(app): State<Arc<App>>,
    Query(q): Query<DetQ>,
    Json(b): Json<NoiseBody>,
) -> ApiResult<Json<Value>> {
    if b.text.len() > PASTE_CAP {
        return Err(api_util::too_large(format!(
            "paste at most {} bytes of events",
            PASTE_CAP
        )));
    }
    if b.text.trim().is_empty() {
        return Err(bad(
            "paste some events first (JSON lines or one JSON array)",
        ));
    }
    let f = open_folder(&app, &q)?;
    let map = field_map(b.map.as_deref())?;
    api_util::blocking(move || Ok(Json(noise_of(&f, &b.text, &map)?))).await
}

// ---- POST /api/detect/new --------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct NewBody {
    /// A subfolder of the rules folder (optional).
    #[serde(default)]
    sub: String,
    title: String,
    #[serde(default = "default_logsource")]
    logsource: String,
    #[serde(default)]
    techniques: Vec<String>,
    #[serde(default = "default_level")]
    level: String,
}

fn default_logsource() -> String {
    "category=process_creation,product=windows".into()
}

fn default_level() -> String {
    "medium".into()
}

/// `POST /api/detect/new`: `indra detect new` into the rules folder (or a
/// subfolder): the rule and its two fixture files, never over a file.
async fn new_rule(
    State(app): State<Arc<App>>,
    Query(q): Query<DetQ>,
    Json(b): Json<NewBody>,
) -> ApiResult<Json<Value>> {
    api_util::writable(&app)?;
    let target = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    let folder = folder_rel(q.folder.as_deref())?;
    let name =
        sigma::new_rule_file(&b.title).map_err(|e| bad(e.replace("--title", "the title")))?;
    let sub = b.sub.trim().replace('\\', "/");
    if sub.starts_with('/') || sub.contains(':') || sub.contains('\0') {
        return Err(forbidden(
            "the subfolder is a folder inside the rules folder, not an absolute path",
        ));
    }
    let sub = sub.trim_matches('/');
    if sub.split('/').any(|p| p == "..") {
        return Err(forbidden("'..' is not allowed in a path"));
    }
    if hidden(sub) {
        return Err(forbidden("a hidden folder is not allowed here"));
    }
    let rel = if sub.is_empty() {
        format!("{}/{}", folder, name)
    } else {
        format!("{}/{}/{}", folder, sub, name)
    };
    let techniques: Vec<String> = b
        .techniques
        .iter()
        .flat_map(|t| t.split([',', ' ']))
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    api_util::blocking(move || {
        let top = folder.split('/').next().unwrap_or_default().to_string();
        // Where the rule goes: inside the target and the rules folder, its
        // folders created there; the files are then created new (never
        // over a file or through a symlink).
        let p = api_util::confined_new(&target, &rel, &[top.as_str()])?;
        let dir = p
            .parent()
            .ok_or_else(|| bad("no folder for the rule"))?
            .to_path_buf();
        let root = api_util::confined(&target, &folder, &[top.as_str()])?;
        if !dir.starts_with(&root) {
            return Err(forbidden(format!(
                "new rules go inside the {} folder",
                folder
            )));
        }
        let written = sigma::new_rule(&dir, &b.title, &b.logsource, &techniques, &b.level)
            .map_err(|e| {
                let shown = format!("{}{}", target.display(), std::path::MAIN_SEPARATOR);
                let e = e
                    .replace(&shown, "")
                    .replace("--logsource", "log source")
                    .replace("--technique", "technique")
                    .replace("--level", "level");
                if e.contains("already exists") {
                    api_util::conflict(e)
                } else {
                    bad(e)
                }
            })?;
        let rels: Vec<String> = written
            .iter()
            .map(|w| api_util::rel_path(&target, w))
            .collect();
        Ok(Json(json!({ "rule": rels[0], "written": rels })))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deck::users::Role;
    use axum::body::Body;
    use axum::http::{header, HeaderMap};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const AUTH: (&str, &str) = ("authorization", "Bearer 0123456789abcdef0123456789abcdef");
    const ORIGIN: (&str, &str) = ("origin", "http://127.0.0.1:7878");

    const RULE_A: &str = "title: Whoami by a web server\nid: 6f2a9a3e-3b4c-4d6e-8f1a-2b3c4d5e6f70\nstatus: test\ndescription: A web server spawning whoami\ndate: 2026-11-29\ntags:\n  - attack.discovery\n  - attack.t1033\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    Image|endswith: '\\whoami.exe'\n  condition: sel\nfalsepositives:\n  - Health scripts\nlevel: high\n";
    const RULE_B: &str = "title: Web scan alerts\nid: 3c1f6a2e-8b7d-4e2a-9f10-5a6b7c8d9e01\nstatus: experimental\ndescription: Wazuh saw a web scan\ndate: 2026-12-10\ntags:\n  - attack.reconnaissance\n  - attack.t1595.002\nlogsource:\n  product: wazuh\ndetection:\n  sel:\n    message|contains: 'Web scan'\n  condition: sel\nfalsepositives:\n  - Authorised scans\nlevel: low\n";

    fn w(p: &Path, s: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    /// A console on a temp target with two rules (one with a failing
    /// fixture line), a sample and a `files` data source.
    fn fixture(name: &str, read_only: bool) -> (Arc<App>, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("indra-detect-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        let t = dir.join("target");
        w(&t.join("detections/win/whoami.yml"), RULE_A);
        w(
            &t.join("detections/win/whoami.match.jsonl"),
            "{\"Image\":\"C:\\\\Windows\\\\System32\\\\whoami.exe\"}\n",
        );
        w(
            &t.join("detections/win/whoami.nomatch.jsonl"),
            "{\"Image\":\"C:\\\\Windows\\\\System32\\\\cmd.exe\"}\n",
        );
        w(&t.join("detections/web/scan.yml"), RULE_B);
        w(
            &t.join("detections/web/scan.match.jsonl"),
            "{\"message\":\"Web scan from 10.0.0.9\"}\n{\"message\":\"nothing here\"}\n",
        );
        w(
            &t.join("detections/samples/day.jsonl"),
            "{\"message\":\"Web scan 1\"}\n{\"message\":\"ok\"}\nnot json\n",
        );
        w(&t.join("triage/notes.yml"), "title: not a rule here\n");
        w(&dir.join("outside.yml"), RULE_A);
        let now = crate::mem::time::format_unix(crate::deck::engage::now() - 3600);
        let logs = dir.join("logs/events.jsonl");
        w(
            &logs,
            &format!(
                "{{\"@timestamp\":\"{0}\",\"message\":\"Web scan probe\",\"host\":{{\"name\":\"web-01\"}}}}\n{{\"@timestamp\":\"{0}\",\"message\":\"Web scan again\",\"host\":{{\"name\":\"web-01\"}}}}\n{{\"@timestamp\":\"{0}\",\"message\":\"login\"}}\n",
                now
            ),
        );
        let cfg = dir.join("indra.toml");
        w(
            &cfg,
            &format!(
                "[[tool]]\nname = \"logs\"\nkind = \"files\"\npaths = [{}]\n",
                toml::Value::String(logs.display().to_string())
            ),
        );
        let mut s = crate::deck::config::load(crate::deck::config::LoadOptions {
            config: Some(cfg),
            targets: vec![t],
            bind: Some("127.0.0.1:0".into()),
            read_only,
            cwd: dir.clone(),
        })
        .unwrap();
        s.data_dir = dir.join("data");
        // The indra harness on this target, whatever the machine has installed.
        let plugin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/indra");
        s.harnesses = vec![crate::deck::config::security_harness_profile(
            &plugin,
            &[dir.join("target")],
        )];
        (App::new(s, TOKEN.into(), true), dir)
    }

    async fn call(
        app: &Arc<App>,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "127.0.0.1:7878");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let body = match body {
            Some(v) => {
                b = b.header("content-type", "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let res = crate::deck::web::router(app.clone())
            .oneshot(b.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
        (status, v)
    }

    async fn get(app: &Arc<App>, uri: &str) -> (StatusCode, Value) {
        call(app, "GET", uri, &[AUTH], None).await
    }

    async fn post(app: &Arc<App>, uri: &str, body: Value) -> (StatusCode, Value) {
        call(app, "POST", uri, &[AUTH, ORIGIN], Some(body)).await
    }

    #[tokio::test]
    async fn rules_rule_and_coverage() {
        let (app, dir) = fixture("happy", false);
        let (s, v) = get(&app, "/api/detect/rules").await;
        assert_eq!(s, StatusCode::OK, "{}", v);
        assert_eq!(v["exists"], true);
        assert_eq!(v["folder"], "detections");
        let rules = v["rules"].as_array().unwrap();
        let paths: Vec<&str> = rules.iter().map(|r| r["path"].as_str().unwrap()).collect();
        assert_eq!(
            paths,
            vec!["detections/web/scan.yml", "detections/win/whoami.yml"]
        );
        let scan = &rules[0];
        assert_eq!(scan["title"], "Web scan alerts");
        assert_eq!(scan["techniques"], json!(["T1595.002"]));
        assert_eq!(scan["logsource"], "wazuh");
        assert_eq!(scan["test"]["status"], "fail");
        assert_eq!(scan["test"]["failures"], 1);
        assert_eq!(scan["fixtures"]["match"], "detections/web/scan.match.jsonl");
        assert_eq!(scan["fixtures"]["nomatch"], Value::Null);
        let who = &rules[1];
        assert_eq!(who["test"]["status"], "pass");
        assert_eq!(
            (who["errors"].as_u64(), who["warnings"].as_u64()),
            (Some(0), Some(0))
        );
        assert_eq!(v["totals"]["pass"], 1);
        assert_eq!(v["totals"]["fail"], 1);
        let samples: Vec<&str> = v["samples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["path"].as_str().unwrap())
            .collect();
        assert!(samples.contains(&"detections/samples/day.jsonl"));
        assert!(v["maps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "ecs"));

        // One rule: the failed fixture line with its event, conversions.
        let (s, r) = get(&app, "/api/detect/rule?path=detections/web/scan.yml").await;
        assert_eq!(s, StatusCode::OK, "{}", r);
        assert_eq!(r["text"], RULE_B);
        let f = &r["tests"][0]["failures"][0];
        assert_eq!(f["message"], "match line 2 did not fire");
        assert_eq!(f["event"], "{\"message\":\"nothing here\"}");
        assert_eq!(r["conversions"]["lucene"]["query"], "message:*Web\\ scan*");
        assert_eq!(
            r["conversions"]["splunk"]["query"],
            "message=\"*Web scan*\""
        );
        assert!(r["fixtures"]["match"]["text"]
            .as_str()
            .unwrap()
            .contains("Web scan"));
        // With a field map, and an unknown one.
        let (s, r) = get(
            &app,
            "/api/detect/rule?path=detections/win/whoami.yml&map=ecs",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(r["conversions"]["lucene"]["query"]
            .as_str()
            .unwrap()
            .contains("process.executable"));
        let (s, _) = get(
            &app,
            "/api/detect/rule?path=detections/win/whoami.yml&map=nope",
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Coverage with wanted techniques and the Navigator layer.
        let (s, c) = get(&app, "/api/detect/coverage?want=T1033,T1595,T1021.002").await;
        assert_eq!(s, StatusCode::OK, "{}", c);
        assert_eq!(c["report"]["rules"], 2);
        let wanted: Vec<(String, String)> = c["report"]["wanted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| {
                (
                    w["technique"].as_str().unwrap().into(),
                    w["status"].as_str().unwrap().into(),
                )
            })
            .collect();
        assert_eq!(
            wanted,
            vec![
                ("T1021.002".to_string(), "missing".to_string()),
                ("T1033".into(), "covered".into()),
                ("T1595".into(), "covered".into())
            ]
        );
        assert_eq!(c["layer"]["domain"], "enterprise-attack");
        assert_eq!(c["engagements_hidden"], false);
        let (s, _) = get(&app, "/api/detect/coverage?want=T99").await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = get(&app, "/api/detect/coverage?engagement=nope").await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        // A missing folder is an answer, not an error.
        let (s, v) = get(&app, "/api/detect/rules?folder=rules").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            (v["exists"].as_bool(), v["rules"].as_array().map(Vec::len)),
            (Some(false), Some(0))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn backtest_noise_and_new() {
        let (app, dir) = fixture("work", false);
        let (s, b) = post(
            &app,
            "/api/detect/backtest",
            json!({ "source": "logs", "since": "7d" }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", b);
        assert_eq!(b["kind"], "files");
        let scan = b["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == "detections/web/scan.yml")
            .unwrap();
        assert_eq!(scan["hits"], 2);
        assert_eq!(scan["top_hosts"][0]["host"], "web-01");
        // One rule only.
        let (s, b) = post(
            &app,
            "/api/detect/backtest",
            json!({ "source": "logs", "path": "detections/win/whoami.yml" }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", b);
        assert_eq!(b["rules"].as_array().unwrap().len(), 1);
        assert_eq!(b["rules"][0]["hits"], 0);
        let (s, _) = post(&app, "/api/detect/backtest", json!({ "source": "nope" })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = post(
            &app,
            "/api/detect/backtest",
            json!({ "source": "logs", "since": "1h", "until": "2h" }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // Noise: a sample in the folder, and pasted events.
        let (s, n) = get(&app, "/api/detect/noise?path=detections/samples/day.jsonl").await;
        assert_eq!(s, StatusCode::OK, "{}", n);
        assert_eq!(
            (n["events"].as_u64(), n["skipped_lines"].as_u64()),
            (Some(2), Some(1))
        );
        let hits = |n: &Value, p: &str| {
            n["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["path"] == p)
                .map(|r| r["hits"].clone())
                .unwrap()
        };
        assert_eq!(hits(&n, "detections/web/scan.yml"), 1);
        let (s, n) = post(
            &app,
            "/api/detect/noise",
            json!({ "text": "[{\"message\":\"Web scan\"},{\"message\":\"Web scan 2\"}]" }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", n);
        assert_eq!(hits(&n, "detections/web/scan.yml"), 2);
        let (s, _) = post(&app, "/api/detect/noise", json!({ "text": "  " })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // New rule: written in the folder, listed, never overwritten.
        let (s, r) = post(
            &app,
            "/api/detect/new",
            json!({ "title": "Certutil download", "sub": "downloads", "techniques": ["T1105"], "level": "high" }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", r);
        assert_eq!(r["rule"], "detections/downloads/certutil-download.yml");
        assert_eq!(r["written"].as_array().unwrap().len(), 3);
        assert!(dir
            .join("target/detections/downloads/certutil-download.nomatch.jsonl")
            .is_file());
        let (_, v) = get(&app, "/api/detect/rules").await;
        assert!(v["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["path"] == "detections/downloads/certutil-download.yml"));
        let (s, e) = post(
            &app,
            "/api/detect/new",
            json!({ "title": "Certutil download", "sub": "downloads" }),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert!(
            !e["error"]
                .as_str()
                .unwrap()
                .contains(&dir.display().to_string()),
            "{}",
            e
        );
        for bad in [
            json!({ "title": "x", "level": "severe" }),
            json!({ "title": "!!!" }),
            json!({ "title": "x", "logsource": "nope=1" }),
            json!({ "title": "x", "techniques": ["X1"] }),
        ] {
            let (s, e) = post(&app, "/api/detect/new", bad.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{} {}", bad, e);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn paths_stay_in_the_rules_folder() {
        let (app, dir) = fixture("confine", false);
        for p in [
            "../outside.yml",
            "detections/../../outside.yml",
            "detections/../triage/notes.yml",
            "triage/notes.yml",
            "/etc/x.yml",
            "C:/x.yml",
            "detections\\..\\..\\outside.yml",
            "detections/win/whoami.match.jsonl",
        ] {
            let (s, e) = get(&app, &format!("/api/detect/rule?path={}", urlenc(p))).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{}: {}", p, e);
        }
        // A file under another top folder, through the folder parameter: refused too.
        let (s, _) = get(
            &app,
            "/api/detect/rule?path=detections/win/whoami.yml&folder=triage",
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        for f in ["../x", "/tmp", ".git", "detections/.hidden", "C:/x"] {
            let (s, e) = get(&app, &format!("/api/detect/rules?folder={}", urlenc(f))).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{}: {}", f, e);
        }
        for p in [
            "../outside.yml",
            "detections/win/whoami.yml",
            "triage/notes.yml",
        ] {
            let (s, _) = get(&app, &format!("/api/detect/noise?path={}", urlenc(p))).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{}", p);
        }
        let (s, _) = post(
            &app,
            "/api/detect/backtest",
            json!({ "source": "logs", "path": "../outside.yml" }),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        for sub in ["../../x", "..", ".hidden", "/abs", "a/../../x"] {
            let (s, e) = post(
                &app,
                "/api/detect/new",
                json!({ "title": "x y", "sub": sub }),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{}: {}", sub, e);
        }
        assert!(!dir.join("x").exists() && !dir.join("target/x").exists());
        let (s, _) = get(&app, "/api/detect/rule?path=detections/none.yml").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let t = dir.join("target/detections");
            symlink(dir.join("outside.yml"), t.join("leak.yml")).unwrap();
            symlink(dir.join("target/triage"), t.join("side")).unwrap();
            let (s, _) = get(&app, "/api/detect/rule?path=detections/leak.yml").await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            let (s, _) = get(&app, "/api/detect/rule?path=detections/side/notes.yml").await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            // Not listed either.
            let (_, v) = get(&app, "/api/detect/rules").await;
            assert!(!v["rules"].as_array().unwrap().iter().any(|r| {
                let p = r["path"].as_str().unwrap();
                p.contains("leak") || p.contains("side")
            }));
            // Never written through.
            let (s, _) = post(
                &app,
                "/api/detect/new",
                json!({ "title": "x y", "sub": "side" }),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            assert!(!dir.join("target/triage/x-y.yml").exists());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    fn urlenc(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{:02X}", b),
            })
            .collect()
    }

    async fn login(app: &Arc<App>, name: &str, pass: &str) -> String {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/login")
            .header("host", "127.0.0.1:7878")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "name": name, "password": pass }).to_string(),
            ))
            .unwrap();
        let res = crate::deck::web::router(app.clone())
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let h: &HeaderMap = res.headers();
        h[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn roles_and_read_only() {
        // The role table: viewers read, operators change or start.
        use crate::deck::users::needed;
        for p in [
            "/api/detect/rules",
            "/api/detect/rule",
            "/api/detect/coverage",
            "/api/detect/noise",
        ] {
            assert_eq!(needed("GET", p), Role::Viewer, "{}", p);
        }
        for p in [
            "/api/detect/backtest",
            "/api/detect/noise",
            "/api/detect/new",
        ] {
            assert_eq!(needed("POST", p), Role::Operator, "{}", p);
        }
        // A backtest answers with log data: never a GET a viewer could make.
        assert_eq!(needed("GET", "/api/detect/backtest"), Role::Viewer);
        let (app, dir) = fixture("roles", false);
        let (s, _) = call(&app, "GET", "/api/detect/backtest", &[AUTH], None).await;
        assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);

        app.users.add("ada", Role::Admin, "ada-pass-12345").unwrap();
        app.users
            .add("ola", Role::Operator, "ola-pass-12345")
            .unwrap();
        app.users
            .add("vic", Role::Viewer, "vic-pass-12345")
            .unwrap();
        let vic = login(&app, "vic", "vic-pass-12345").await;
        let ola = login(&app, "ola", "ola-pass-12345").await;
        let as_ = |c: &str| vec![("cookie", c.to_string())];
        fn hdr<'a>(c: &'a [(&'static str, String)]) -> Vec<(&'a str, &'a str)> {
            let mut v: Vec<(&str, &str)> = c.iter().map(|(k, v)| (*k, v.as_str())).collect();
            v.push(ORIGIN);
            v
        }
        let v = as_(&vic);
        let o = as_(&ola);
        for uri in [
            "/api/detect/rules",
            "/api/detect/rule?path=detections/win/whoami.yml",
            "/api/detect/coverage",
            "/api/detect/noise?path=detections/samples/day.jsonl",
        ] {
            let (s, e) = call(&app, "GET", uri, &hdr(&v), None).await;
            assert_eq!(s, StatusCode::OK, "{}: {}", uri, e);
        }
        // A viewer does not see which engagements have a detection check.
        let (_, c) = call(&app, "GET", "/api/detect/coverage", &hdr(&v), None).await;
        assert_eq!(c["engagements_hidden"], true);
        let (s, _) = call(
            &app,
            "GET",
            "/api/detect/coverage?engagement=all",
            &hdr(&v),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (_, c) = call(
            &app,
            "GET",
            "/api/detect/coverage?engagement=all",
            &hdr(&o),
            None,
        )
        .await;
        assert_eq!(c["engagements_hidden"], false);
        let posts = [
            ("/api/detect/backtest", json!({ "source": "logs" })),
            ("/api/detect/noise", json!({ "text": "{\"a\":1}" })),
            ("/api/detect/new", json!({ "title": "By an operator" })),
        ];
        for (uri, body) in &posts {
            let (s, _) = call(&app, "POST", uri, &hdr(&v), Some(body.clone())).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "viewer {}", uri);
            let (s, e) = call(&app, "POST", uri, &hdr(&o), Some(body.clone())).await;
            assert_eq!(s, StatusCode::OK, "operator {}: {}", uri, e);
        }
        // Without a session or token: nothing.
        let (s, _) = call(&app, "GET", "/api/detect/rules", &[], None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(dir);

        // Read-only: reading and checking work, writing does not.
        let (app, dir) = fixture("ro", true);
        let (s, _) = get(&app, "/api/detect/rules").await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = post(&app, "/api/detect/noise", json!({ "text": "{\"a\":1}" })).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = post(&app, "/api/detect/backtest", json!({ "source": "logs" })).await;
        assert_eq!(s, StatusCode::OK);
        let (s, e) = post(&app, "/api/detect/new", json!({ "title": "Read only" })).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{}", e);
        assert!(!dir.join("target/detections/read-only.yml").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
