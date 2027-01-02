//! `/api/findings/*`: the API of the Findings page (`ui/pages/findings.js`).
//!
//! One list of everything the reviews found, across all runs of a harness,
//! and what happens to each finding until it is closed.
//!
//! | Endpoint | Role | Answer |
//! |---|---|---|
//! | `GET /api/findings?h=` | Viewer | every finding once, with its state, owner and ticket (`counts=1`: only the counts) |
//! | `GET /api/findings/item?h=&id=` | Viewer | one finding in full, the runs that saw it and its history |
//! | `POST /api/findings/update` | Operator | state, owner, due date or a note, for one or many |
//! | `POST /api/findings/ticket` | Operator | create tickets in a connected tracker (`dry_run`: show the text) |
//! | `POST /api/findings/link` | Operator | link an existing ticket, or unlink it |
//! | `POST /api/findings/sync` | Operator | ask the trackers how the linked tickets are doing |
//!
//! A finding is one fingerprint in one codebase, however many runs report it.
//! Its state is `new`, `confirmed`, `fixing`, `verify` or `closed` (with a
//! resolution: fixed, false-positive, accepted-risk, duplicate). People move
//! it; that is kept in the database (`db.rs`), never in the run, whose evidence
//! stays as it was written. The one
//! exception is calling something a false alarm (or taking that back), which
//! is the run page's triage: it changes the finding's status in the run and
//! records the lesson, so the next review knows.
//!
//! Some things change the state by themselves, worked out when it is read
//! ([`effective`]): a closed, fixed finding that a newer run reports again or
//! a retest still reproduces is open again, and so is an accepted risk past
//! its date. A ticket that is done moves its finding to `verify`, not to
//! `closed`: done in the tracker means somebody says so, a retest shows it.
//!
//! What leaves for a tracker is `publish::record`: never evidence, payloads
//! or steps to exploit.

use crate::deck::api_util::{self, bad, internal, not_found, ApiError, ApiResult, App};
use crate::deck::config::Harness;
use crate::deck::db::{self, Db};
use crate::deck::trackers::{key_from, one_way, NewTicket};
use crate::findings::{field, fingerprint};
use crate::mem::time::{format_unix, now_iso};
use axum::extract::{Query, Request, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

pub const STATES: [&str; 5] = ["new", "confirmed", "fixing", "verify", "closed"];
pub const RESOLUTIONS: [&str; 4] = ["fixed", "false-positive", "accepted-risk", "duplicate"];
/// The newest runs read for the list.
const RUNS_MAX: usize = 400;
/// The most read of one findings file.
const FILE_CAP: u64 = 16 << 20;
/// The most related findings shown with one.
const RELATED_MAX: usize = 8;
/// The most findings one request changes, and the most tickets it creates.
const UPDATE_MAX: usize = 500;
const TICKETS_MAX: usize = 25;

/// This page's routes, merged into the console's router behind its guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/findings/ping", get(ping))
        .route("/api/findings", get(list))
        .route("/api/findings/item", get(item))
        .route("/api/findings/update", post(update))
        .route("/api/findings/ticket", post(ticket))
        .route("/api/findings/link", post(link))
        .route("/api/findings/sync", post(sync))
}

async fn ping(req: Request) -> Json<Value> {
    api_util::ping("findings", &req)
}

// ---- what the console keeps about a finding --------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Ticket {
    pub connector: String,
    pub kind: String,
    pub key: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub state: String,
    /// The tracker counts that state as done.
    #[serde(default)]
    pub done: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Event {
    pub at: String,
    pub by: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    /// None until a person (or a ticket) moved it: then the run decides.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub owner: String,
    /// `YYYY-MM-DD`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub due: String,
    /// An accepted risk is open again after this day.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub expires: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<Ticket>,
    /// The runs that had reported it, and its latest retest, when its state
    /// was set: only news after that can change the state by itself.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub seen_runs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen_retest: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<Event>,
}

/// What is kept about the findings, in `indra.db` (see `db.rs`). The console
/// and `indra mcp` may both have it open.
pub struct Store {
    db: Arc<Db>,
    data_dir: PathBuf,
    /// One request creates tickets at a time, so a double click does not
    /// create two.
    creating: tokio::sync::Mutex<()>,
}

/// The kind of the rows with a [`Record`], by finding.
const KEPT: &str = "finding";

fn node_id(finding: &str) -> String {
    format!("finding:{}", finding)
}

/// Save a record, and say in the graph who has the finding and which ticket
/// is about it.
fn keep(t: &Connection, id: &str, r: &Record) -> Result<(), String> {
    let body = serde_json::to_string(r).map_err(|e| e.to_string())?;
    db::put(t, KEPT, id, 0, &body)?;
    let me = node_id(id);
    db::unlink(t, &me, "owned_by")?;
    db::unlink(t, &me, "tracked_by")?;
    if !r.owner.is_empty() {
        let team = format!("team:{}", r.owner);
        db::node(t, &team, "team", &r.owner, &json!({}))?;
        db::link(t, &me, "owned_by", &team, &json!({}))?;
    }
    if let Some(k) = &r.ticket {
        let ticket = format!("ticket:{}:{}", k.connector, k.key);
        db::node(t, &ticket, "ticket", &k.key, &json!(k))?;
        db::link(t, &me, "tracked_by", &ticket, &json!({}))?;
    }
    Ok(())
}

/// A record from the `findings.json` of an older indra.
pub(crate) fn import(t: &Connection, id: &str, r: Value) -> Result<(), String> {
    match serde_json::from_value::<Record>(r) {
        Ok(r) => keep(t, id, &r),
        Err(e) => {
            eprintln!("indra: findings.json: {} is left out: {}", id, e);
            Ok(())
        }
    }
}

impl Store {
    pub fn open(db: Arc<Db>, data_dir: PathBuf) -> Store {
        Store {
            db,
            data_dir,
            creating: tokio::sync::Mutex::new(()),
        }
    }

    /// Held while tickets are created, here or by another indra.
    async fn create_lock(
        &self,
    ) -> Result<(tokio::sync::MutexGuard<'_, ()>, std::fs::File), String> {
        let one = self.creating.lock().await;
        let p = self.data_dir.join("findings-tickets.lock");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&p)
            .map_err(|e| format!("{}: {}", p.display(), e))?;
        f.try_lock().map_err(|_| {
            "another indra on this computer is creating tickets: try again in a moment".to_string()
        })?;
        Ok((one, f))
    }

    fn get(&self, id: &str) -> ApiResult<Record> {
        let text = self.db.read(|c| db::get(c, KEPT, id)).map_err(internal)?;
        match text {
            None => Ok(Record::default()),
            Some(t) => serde_json::from_str(&t).map_err(|e| internal(format!("{}: {}", id, e))),
        }
    }

    fn all(&self) -> ApiResult<HashMap<String, Record>> {
        let rows = self.db.read(|c| db::rows(c, KEPT)).map_err(internal)?;
        rows.into_iter()
            .map(|(id, t)| match serde_json::from_str(&t) {
                Ok(r) => Ok((id, r)),
                Err(e) => Err(internal(format!("{}: {}", id, e))),
            })
            .collect()
    }

    /// Change one record and save. Nothing changes when saving fails.
    fn edit(&self, id: &str, f: impl FnOnce(&mut Record)) -> ApiResult<Record> {
        self.db
            .write(|t| {
                let mut r: Record = match db::get(t, KEPT, id)? {
                    Some(b) => serde_json::from_str(&b).map_err(|e| format!("{}: {}", id, e))?,
                    None => Record::default(),
                };
                f(&mut r);
                let n = r.events.len();
                if n > 200 {
                    r.events.drain(..n - 200);
                }
                keep(t, id, &r)?;
                Ok(r)
            })
            .map_err(internal)
    }
}

// ---- reading the runs ------------------------------------------------------------------

/// One run that reported a finding.
#[derive(Clone)]
struct Seen {
    key: String,
    run: String,
    when: u64,
    dir: PathBuf,
    /// Its line in the file, and whether that file is `verified.jsonl`.
    index: usize,
    verified: bool,
    /// The run's folder was deleted: only the database has it.
    gone: bool,
    finding: Value,
}

/// One finding: the newest run that reported it first.
struct Group {
    id: String,
    fingerprint: String,
    target: String,
    seen: Vec<Seen>,
    retest: Option<Value>,
    /// A newer full review of the same code no longer reports it.
    missing: bool,
}

/// The findings in one file, with their line numbers (blank lines not
/// counted, as the run page counts them).
fn parse(p: &Path) -> Option<Vec<(usize, Value)>> {
    if std::fs::metadata(p).ok()?.len() > FILE_CAP {
        return None;
    }
    let text = std::fs::read_to_string(p).ok()?;
    Some(
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .enumerate()
            .filter_map(|(i, l)| Some((i, serde_json::from_str::<Value>(l).ok()?)))
            // Other harnesses write other results: only what looks like a finding.
            .filter(|(_, v)| v.is_object() && !field(v, "severity").is_empty())
            .filter(|(_, v)| !field(v, "title").is_empty() || !field(v, "file").is_empty())
            .collect(),
    )
}

/// A file's size and time: it is read again only when they change.
fn stamp(p: &Path) -> String {
    let Ok(m) = std::fs::metadata(p) else {
        return "-".into();
    };
    let at = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .unwrap_or_default();
    format!("{}.{}", m.len(), at.as_nanos())
}

/// Seconds since 1970 from a run's name (`run-20261231-101500`), which stays
/// when triage touches its files; else when its file changed.
fn run_time(name: &str, file: &Path) -> u64 {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    for (i, _) in name.char_indices() {
        let Some(s) = name.get(i..i + 15) else { break };
        let (d, t) = (s.get(..8), s.get(9..));
        if let (Some(d), Some(t), b'-') = (d, t, s.as_bytes()[8]) {
            if digits(d) && digits(t) {
                let n = |a: usize, b: usize, x: &str| x[a..b].parse::<i64>().unwrap_or(0);
                let (y, m, day) = (n(0, 4, d), n(4, 6, d), n(6, 8, d));
                if (1..=12).contains(&m) && (1..=31).contains(&day) && y >= 1970 {
                    // Days from a civil date (Howard Hinnant).
                    let yy = if m <= 2 { y - 1 } else { y };
                    let era = yy / 400;
                    let yoe = yy - era * 400;
                    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
                    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
                    let days = era * 146_097 + doe - 719_468;
                    return (days * 86_400 + n(0, 2, t) * 3600 + n(2, 4, t) * 60 + n(4, 6, t)).max(0)
                        as u64;
                }
            }
        }
    }
    crate::deck::discover::mtime(file)
}

/// The run folders: the harness's on this machine, and the ones fetched
/// from other machines.
fn run_dirs(h: &Harness, data_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = crate::deck::runs::run_dirs(h);
    if h.findings.iter().any(|f| f == "verified.jsonl") {
        let sub = |p: &Path| -> Vec<(String, PathBuf)> {
            std::fs::read_dir(p)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                .collect()
        };
        for (node, d) in sub(&data_dir.join("fetched")) {
            for (run, p) in sub(&d) {
                out.push((format!("n:{}:{}", node, run), p));
            }
        }
    }
    out
}

fn group_id(target: &str, fp: &str) -> String {
    let h = Sha256::digest(target.as_bytes());
    let t: String = h.iter().take(4).map(|b| format!("{:02x}", b)).collect();
    format!("{}-{}", fp, t)
}

/// One run, as the database has it.
#[derive(Clone, Serialize, Deserialize)]
struct Run {
    harness: String,
    key: String,
    name: String,
    when: u64,
    dir: PathBuf,
    /// The codebase it looked at.
    target: String,
    /// It has a `verified.jsonl`.
    verified: bool,
    /// A full review: what it does not report is probably gone.
    full: bool,
    /// Its files when they were read.
    stamp: String,
}

fn run_id(harness: &str, dir: &Path) -> String {
    format!("run:{}:{}", harness, dir.display())
}

/// Read one run's files into the graph: what it found, and where.
fn read_run(t: &Connection, r: &Run, file: &Path) -> Result<(), String> {
    // Too big, or being replaced right now: keep what there is.
    let Some(list) = parse(file) else {
        return Ok(());
    };
    let retests = crate::deck::retest::latest(&r.dir);
    let me = run_id(&r.harness, &r.dir);
    let project = format!("project:{}", r.target);
    let name = Path::new(&r.target)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| r.target.clone());
    let none = json!({});
    db::node(t, &me, "run", &r.name, &json!(r))?;
    db::node(t, &project, "project", &name, &none)?;
    db::link(t, &me, "of", &project, &none)?;
    // It may report less than when it was read before.
    t.execute(
        "DELETE FROM edge WHERE dst = ?1 AND rel = 'found_in'",
        [&me],
    )
    .map_err(db::er)?;
    let mut here = HashSet::new();
    for (index, f) in &list {
        let fp = fingerprint(f);
        if !here.insert(fp.clone()) {
            continue;
        }
        let id = node_id(&group_id(&r.target, &fp));
        let class = field(f, "class").to_lowercase();
        let path = field(f, "file");
        let about = json!({ "fingerprint": fp, "target": r.target, "severity": field(f, "severity").to_lowercase() });
        db::node(t, &id, "finding", &field(f, "title"), &about)?;
        db::link(
            t,
            &id,
            "found_in",
            &me,
            &json!({ "index": index, "finding": f, "retest": retests.get(&fp) }),
        )?;
        db::link(t, &id, "of", &project, &none)?;
        for (rel, kind, node, label) in [
            ("is_a", "class", format!("class:{}", class), &class),
            ("in", "file", format!("file:{}:{}", r.target, path), &path),
        ] {
            db::unlink(t, &id, rel)?;
            if !label.is_empty() {
                db::node(t, &node, kind, label, &none)?;
                db::link(t, &id, rel, &node, &none)?;
            }
        }
    }
    Ok(())
}

/// The harness's runs in the database, newest first.
fn runs_of(c: &Connection, harness: &str) -> Result<Vec<Run>, String> {
    let mut q = c
        .prepare_cached("SELECT props FROM node WHERE kind = 'run'")
        .map_err(db::er)?;
    let rows = q.query_map([], |r| r.get::<_, String>(0)).map_err(db::er)?;
    let mut out = vec![];
    for r in rows {
        let r: Run = serde_json::from_str(&r.map_err(db::er)?).map_err(|e| e.to_string())?;
        if r.harness == harness {
            out.push(r);
        }
    }
    out.sort_by(|a, b| b.when.cmp(&a.when).then_with(|| b.name.cmp(&a.name)));
    Ok(out)
}

/// Every finding of the harness's runs, once. Also how many runs have
/// findings, and how many older runs were left out.
///
/// The runs' folders are where agents write; whatever is new or changed there
/// goes into the database first, and the answer comes from the database. So a
/// finding stays when somebody deletes the run's folder.
fn collect(h: &Harness, db: &Db, data_dir: &Path) -> Result<(Vec<Group>, usize, usize), String> {
    let mut on_disk: Vec<(Run, PathBuf)> = run_dirs(h, data_dir)
        .into_iter()
        .filter_map(|(key, dir)| {
            let file = h
                .findings
                .iter()
                .map(|f| dir.join(f))
                .find(|p| p.is_file())?;
            let name = dir.file_name()?.to_string_lossy().into_owned();
            let verified = file.file_name().is_some_and(|n| n == "verified.jsonl");
            let imported = dir.join("import.json").is_file();
            let r = Run {
                harness: h.name.clone(),
                key,
                when: run_time(&name, &file),
                target: crate::deck::lessons::target_of(&dir),
                verified,
                full: verified && name.starts_with("run-") && !imported,
                stamp: format!("{} {}", stamp(&file), stamp(&dir.join("retests.jsonl"))),
                name,
                dir,
            };
            Some((r, file))
        })
        .collect();
    on_disk.sort_by(|a, b| {
        b.0.when
            .cmp(&a.0.when)
            .then_with(|| b.0.name.cmp(&a.0.name))
    });
    let known: HashMap<PathBuf, Value> = db
        .read(|c| runs_of(c, &h.name))?
        .into_iter()
        .map(|r| (r.dir.clone(), json!(r)))
        .collect();
    let news: Vec<&(Run, PathBuf)> = on_disk
        .iter()
        .take(RUNS_MAX)
        .filter(|(r, _)| known.get(&r.dir) != Some(&json!(r)))
        .collect();
    if !news.is_empty() {
        db.write(|t| news.iter().try_for_each(|(r, file)| read_run(t, r, file)))?;
    }

    // A deleted run still counts while its project is one of the harness's.
    let here: HashSet<&PathBuf> = on_disk.iter().map(|(r, _)| &r.dir).collect();
    let targets: HashSet<String> = h
        .targets
        .iter()
        .map(|t| crate::deck::lessons::target_key(&t.display().to_string()))
        .collect();
    let found = db.read(|c| {
        let mut runs = runs_of(c, &h.name)?;
        runs.retain(|r| {
            here.contains(&r.dir)
                || (!r.dir.exists() && (r.key.starts_with("n:") || targets.contains(&r.target)))
        });
        let gone = runs.iter().filter(|r| !here.contains(&r.dir)).count();
        let left_out = (on_disk.len() + gone).saturating_sub(RUNS_MAX);
        runs.truncate(RUNS_MAX);
        let mut q = c
            .prepare_cached("SELECT props FROM edge WHERE dst = ?1 AND rel = 'found_in'")
            .map_err(db::er)?;
        let mut out: Vec<(Run, Vec<Value>)> = vec![];
        for r in runs {
            let rows = q
                .query_map([run_id(&r.harness, &r.dir)], |x| x.get::<_, String>(0))
                .map_err(db::er)?;
            let mut list = vec![];
            for x in rows {
                let x = x.map_err(db::er)?;
                list.push(serde_json::from_str::<Value>(&x).map_err(|e| e.to_string())?);
            }
            list.sort_by_key(|e| e["index"].as_u64());
            out.push((r, list));
        }
        Ok((out, left_out))
    })?;
    let (runs, left_out) = found;

    let mut groups: Vec<Group> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    // The newest full, verified review of each codebase.
    let mut full: HashMap<String, (u64, String)> = HashMap::new();
    let n = runs.len();
    for (r, list) in runs {
        if r.full {
            full.entry(r.target.clone())
                .or_insert((r.when, r.name.clone()));
        }
        let gone = !here.contains(&r.dir);
        for mut e in list {
            let index = e["index"].as_u64().unwrap_or(0) as usize;
            let (f, retest) = (e["finding"].take(), e["retest"].take());
            let fp = fingerprint(&f);
            let id = group_id(&r.target, &fp);
            let i = *at.entry(id.clone()).or_insert_with(|| {
                groups.push(Group {
                    id,
                    fingerprint: fp,
                    target: r.target.clone(),
                    seen: vec![],
                    retest: None,
                    missing: false,
                });
                groups.len() - 1
            });
            let g = &mut groups[i];
            g.seen.push(Seen {
                key: r.key.clone(),
                run: r.name.clone(),
                when: r.when,
                dir: r.dir.clone(),
                index,
                verified: r.verified,
                gone,
                finding: f,
            });
            if !retest.is_null() {
                let newer = g
                    .retest
                    .as_ref()
                    .is_none_or(|old| field(&retest, "at") > field(old, "at"));
                if newer {
                    g.retest = Some(retest);
                }
            }
        }
    }
    for g in &mut groups {
        let s = &g.seen[0];
        g.missing = full
            .get(&g.target)
            .is_some_and(|(when, run)| *when > s.when && *run != s.run);
    }
    Ok((groups, n, left_out))
}

/// Other findings that share something with this one: the file, the ticket,
/// or the kind of problem. Its id and what they share, the closest first.
fn related(db: &Db, id: &str) -> Result<Vec<(String, &'static str)>, String> {
    db.read(|c| {
        let mut q = c
            .prepare_cached(
                "SELECT other.src, other.rel FROM edge me
                 JOIN edge other ON other.dst = me.dst AND other.rel = me.rel
                 WHERE me.src = ?1 AND other.src <> me.src
                   AND me.rel IN ('in', 'tracked_by', 'is_a')
                 ORDER BY CASE me.rel WHEN 'in' THEN 0 WHEN 'tracked_by' THEN 1 ELSE 2 END, other.src",
            )
            .map_err(db::er)?;
        let rows = q
            .query_map([node_id(id)], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(db::er)?;
        let mut seen = HashSet::new();
        let mut out = vec![];
        for r in rows {
            let (other, rel) = r.map_err(db::er)?;
            let Some(other) = other.strip_prefix("finding:") else {
                continue;
            };
            if seen.insert(other.to_string()) {
                out.push((
                    other.to_string(),
                    match rel.as_str() {
                        "in" => "same file",
                        "tracked_by" => "same ticket",
                        _ => "same kind of problem",
                    },
                ));
            }
        }
        Ok(out)
    })
}

// ---- the state -------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Now {
    pub state: String,
    pub resolution: Option<String>,
    /// Why it is open again, when it was closed.
    pub reopened: Option<String>,
}

/// What a finding's state is now: what a person set, and what happened since.
/// `status` and `triaged` are the newest run's, `runs` every run that
/// reported it, `today` is `YYYY-MM-DD`.
pub(crate) fn effective(
    r: &Record,
    status: &str,
    triaged: bool,
    runs: &[&str],
    retest: Option<&Value>,
    today: &str,
) -> Now {
    let open = |s: &str| Now {
        state: s.into(),
        ..Default::default()
    };
    let closed = |why: &str| Now {
        state: "closed".into(),
        resolution: Some(why.into()),
        reopened: None,
    };
    let again = |why: String| Now {
        state: "confirmed".into(),
        resolution: None,
        reopened: Some(why),
    };
    let Some(state) = r.state.as_deref() else {
        // Nobody touched it here: the review's own verdict, or the triage
        // somebody did on the run's page.
        return match status {
            "false-positive" => closed("false-positive"),
            _ if triaged => open("confirmed"),
            _ => open("new"),
        };
    };
    let news = retest.filter(|t| r.seen_retest.as_deref() != t["at"].as_str());
    let reproduced = news.is_some_and(|t| t["verdict"] == "reproducible");
    if state != "closed" {
        // Called a false alarm on the run's page meanwhile.
        if status == "false-positive" {
            return closed("false-positive");
        }
        if state == "verify" && reproduced {
            return again("the retest shows it is still there".into());
        }
        return open(state);
    }
    let resolution = r.resolution.as_deref().unwrap_or("fixed");
    if resolution == "fixed" {
        if reproduced {
            return again("a retest shows it is still there".into());
        }
        if status != "false-positive" {
            if let Some(run) = runs.iter().find(|x| !r.seen_runs.iter().any(|s| s == *x)) {
                return again(format!("{} found it again", run));
            }
        }
    }
    if resolution == "accepted-risk" && !r.expires.is_empty() && r.expires.as_str() < today {
        return again(format!("the risk was accepted until {}", r.expires));
    }
    closed(resolution)
}

fn now_of(g: &Group, r: &Record) -> Now {
    let f = &g.seen[0].finding;
    let runs: Vec<&str> = g.seen.iter().map(|s| s.run.as_str()).collect();
    let triaged = f["triage"]["to"].as_str().is_some();
    effective(
        r,
        &field(f, "status"),
        triaged,
        &runs,
        g.retest.as_ref(),
        &now_iso()[..10],
    )
}

/// One finding as the list shows it.
fn brief(g: &Group, r: &Record, targets: &[String]) -> Value {
    let (s, f) = (&g.seen[0], &g.seen[0].finding);
    let now = now_of(g, r);
    let today = &now_iso()[..10];
    let name = match s.key.strip_prefix("n:").and_then(|k| k.split_once(':')) {
        Some((node, _)) => node.to_string(),
        None => Path::new(&g.target)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| g.target.clone()),
    };
    json!({
        "id": g.id,
        "fingerprint": g.fingerprint,
        "finding": field(f, "id"),
        "title": field(f, "title"),
        "severity": field(f, "severity").to_lowercase(),
        "class": field(f, "class"),
        "file": field(f, "file"),
        "line": f.get("line").cloned().unwrap_or(Value::Null),
        "status": field(f, "status"),
        "verified": s.verified,
        "reachability": field(f, "reachability"),
        "state": now.state,
        "resolution": now.resolution,
        "reopened": now.reopened,
        "reason": r.reason,
        "owner": r.owner,
        "due": r.due,
        "overdue": !r.due.is_empty() && now.state != "closed" && r.due.as_str() < today,
        "expires": r.expires,
        "ticket": r.ticket,
        "retest": g.retest,
        "missing": g.missing && now.state != "closed",
        "run": { "key": s.key, "name": s.run, "when": s.when, "dir": s.dir.display().to_string(), "gone": s.gone },
        "last_seen": s.when,
        "first_seen": g.seen.last().map(|x| x.when),
        "times": g.seen.len(),
        "target": {
            "name": name, "path": g.target,
            // Where an agent can work on it on this machine, if anywhere.
            "index": targets.iter().position(|t| *t == g.target),
        },
    })
}

/// The folders agents work in on this machine, in the launch form's order.
fn target_keys(app: &App, h: &Harness) -> Vec<String> {
    crate::deck::web::node_targets(app, h, crate::deck::nodes::LOCAL)
        .unwrap_or_default()
        .iter()
        .map(|t| crate::deck::lessons::target_key(t))
        .collect()
}

/// The findings of a harness, and its target folders, off the async runtime.
async fn load(app: &Arc<App>, h: Option<&str>) -> ApiResult<(Vec<Group>, Vec<String>, Value)> {
    let harness = app.harness(h)?;
    let app = app.clone();
    api_util::blocking(move || {
        let (groups, runs, left_out) =
            collect(&harness, &app.db, &app.settings().data_dir).map_err(internal)?;
        let targets = target_keys(&app, &harness);
        Ok((
            groups,
            targets,
            json!({ "runs": runs, "left_out": left_out }),
        ))
    })
    .await
}

fn connectors(app: &App) -> Value {
    json!(app
        .settings()
        .connectors
        .iter()
        .map(|c| json!({ "name": c.name, "kind": c.kind, "project": c.project, "team": c.team, "server": c.server, "one_way": one_way(&c.kind) }))
        .collect::<Vec<_>>())
}

#[derive(Deserialize)]
struct ListQ {
    h: Option<String>,
    counts: Option<u8>,
}

async fn list(State(app): State<Arc<App>>, Query(q): Query<ListQ>) -> ApiResult<Json<Value>> {
    let (groups, targets, meta) = load(&app, q.h.as_deref()).await?;
    let kept = app.findings.all()?;
    let none = Record::default();
    let all: Vec<Value> = groups
        .iter()
        .map(|g| brief(g, kept.get(&g.id).unwrap_or(&none), &targets))
        .collect();
    let mut counts: BTreeMap<&str, usize> = STATES.iter().map(|s| (*s, 0)).collect();
    for f in &all {
        if let Some(n) = f["state"].as_str().and_then(|s| counts.get_mut(s)) {
            *n += 1;
        }
    }
    let mut out = json!({ "counts": counts, "total": all.len(), "runs": meta["runs"], "left_out": meta["left_out"] });
    if q.counts.unwrap_or(0) == 0 {
        out["findings"] = json!(all);
        out["connectors"] = connectors(&app);
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
struct ItemQ {
    h: Option<String>,
    id: String,
}

fn no_finding() -> ApiError {
    not_found("no such finding: its run may have been deleted (reload the page)")
}

/// What one finding's page shows, besides the list's fields.
const DETAIL: [&str; 19] = [
    "why_it_matters",
    "mitigation",
    "source",
    "sink",
    "data_flow",
    "payload",
    "poc",
    "evidence",
    "cvss",
    "cwe",
    "owasp",
    "confidence",
    "verification",
    "entry_point",
    "chained_with",
    "threats",
    "pr_impact",
    "scanner",
    "triage",
];

fn full(g: &Group, r: &Record, targets: &[String]) -> Value {
    let mut out = brief(g, r, targets);
    let f = &g.seen[0].finding;
    let mut d = json!({});
    for k in DETAIL {
        if crate::findings::truthy(f, k) {
            d[k] = f[k].clone();
        }
    }
    out["detail"] = d;
    out["seen"] = json!(g
        .seen
        .iter()
        .map(|s| json!({ "key": s.key, "run": s.run, "when": s.when, "status": field(&s.finding, "status"), "gone": s.gone }))
        .collect::<Vec<_>>());
    // Everything that happened, newest first.
    let mut ev: Vec<Value> = r.events.iter().rev().map(|e| json!(e)).collect();
    for (i, s) in g.seen.iter().enumerate() {
        let first = i + 1 == g.seen.len();
        let text = format!(
            "{} {}",
            if first { "Found by" } else { "Seen again by" },
            s.run
        );
        ev.push(json!({ "at": format_unix(s.when), "by": "review", "text": text, "run": if s.gone { Value::Null } else { json!(s.key) } }));
    }
    if let Some(t) = &g.retest {
        ev.push(json!({ "at": field(t, "at"), "by": "retest", "text": format!("Retest: {}. {}", field(t, "verdict"), field(t, "why")) }));
    }
    ev.sort_by_key(|e| std::cmp::Reverse(field(e, "at")));
    out["events"] = json!(ev);
    out
}

async fn item(State(app): State<Arc<App>>, Query(q): Query<ItemQ>) -> ApiResult<Json<Value>> {
    let (groups, targets, _) = load(&app, q.h.as_deref()).await?;
    let g = groups
        .iter()
        .find(|g| g.id == q.id)
        .ok_or_else(no_finding)?;
    let kept = app.findings.all()?;
    let mut out = full(g, kept.get(&g.id).unwrap_or(&Record::default()), &targets);
    out["related"] = near(&app.db, &groups, &kept, g).map_err(internal)?;
    Ok(Json(out))
}

/// The related findings, as the finding's page shows them.
fn near(
    db: &Db,
    groups: &[Group],
    kept: &HashMap<String, Record>,
    g: &Group,
) -> Result<Value, String> {
    let none = Record::default();
    let by_id: HashMap<&str, &Group> = groups.iter().map(|g| (g.id.as_str(), g)).collect();
    Ok(related(db, &g.id)?
        .iter()
        .filter_map(|(id, why)| {
            let x = by_id.get(id.as_str())?;
            let b = brief(x, kept.get(id).unwrap_or(&none), &[]);
            Some(json!({
                "id": id, "why": why, "title": b["title"], "severity": b["severity"],
                "state": b["state"], "project": b["target"]["name"],
            }))
        })
        .take(RELATED_MAX)
        .collect())
}

// ---- changing it -----------------------------------------------------------------------

fn one_line(what: &str, v: &str, max: usize) -> ApiResult<String> {
    let v = v.trim();
    if v.chars().count() > max || v.chars().any(char::is_control) {
        return Err(bad(format!(
            "{}: one line of at most {} characters",
            what, max
        )));
    }
    Ok(v.to_string())
}

fn text(what: &str, v: &str) -> ApiResult<String> {
    let v = v.trim();
    if v.len() > 2000 || v.chars().any(|c| c.is_control() && c != '\n') {
        return Err(bad(format!(
            "{} is too long (2000 at most) or has control characters",
            what
        )));
    }
    Ok(v.to_string())
}

/// Empty, or a day as `YYYY-MM-DD`.
fn day(what: &str, v: &str) -> ApiResult<String> {
    let v = v.trim();
    let p: Vec<&str> = v.split('-').collect();
    let num = |s: &str, n: usize, max: u32| {
        s.len() == n && s.parse::<u32>().is_ok_and(|x| (1..=max).contains(&x))
    };
    if v.is_empty() || (p.len() == 3 && num(p[0], 4, 9999) && num(p[1], 2, 12) && num(p[2], 2, 31))
    {
        return Ok(v.to_string());
    }
    Err(bad(format!("{} must be a day like 2027-01-31", what)))
}

fn state_label(s: &str) -> &str {
    match s {
        "new" => "New",
        "confirmed" => "Confirmed",
        "fixing" => "In progress",
        "verify" => "To verify",
        "closed" => "Closed",
        x => x,
    }
}

fn resolution_label(s: &str) -> &str {
    match s {
        "fixed" => "fixed",
        "false-positive" => "false alarm",
        "accepted-risk" => "risk accepted",
        "duplicate" => "duplicate",
        x => x,
    }
}

#[derive(Deserialize, Default)]
struct UpdateReq {
    h: Option<String>,
    ids: Vec<String>,
    state: Option<String>,
    resolution: Option<String>,
    #[serde(default)]
    reason: String,
    expires: Option<String>,
    owner: Option<String>,
    due: Option<String>,
    note: Option<String>,
    /// Also tell the linked ticket: a comment, and its state where the
    /// connector maps one.
    #[serde(default)]
    tell_ticket: bool,
}

fn ids_ok(ids: &[String], max: usize) -> ApiResult<()> {
    if ids.is_empty() {
        return Err(bad("choose at least one finding"));
    }
    if ids.len() > max {
        return Err(bad(format!("at most {} findings at a time", max)));
    }
    Ok(())
}

/// The same for a run whose folder is gone: only the database has its status.
fn set_gone(db: &Db, g: &Group, status: &str) -> Result<(), String> {
    let s = &g.seen[0];
    db.write(|t| {
        t.execute(
            "UPDATE edge SET props = json_set(props, '$.finding.status', ?1)
             WHERE src = ?2 AND rel = 'found_in'
               AND dst IN (SELECT id FROM node WHERE kind = 'run' AND json_extract(props, '$.dir') = ?3)",
            rusqlite::params![status, node_id(&g.id), s.dir.display().to_string()],
        )
        .map_err(db::er)?;
        Ok(())
    })
}

/// Keep the run's own status in step when a person calls a finding a false
/// alarm, or takes that back.
fn triage_run(app: &App, g: &Group, to: &Now, reason: &str) -> ApiResult<()> {
    let s = &g.seen[0];
    if !s.verified {
        return Ok(());
    }
    let status = field(&s.finding, "status");
    let fp = to.resolution.as_deref() == Some("false-positive");
    let want = match (fp, status == "false-positive") {
        (true, false) => "false-positive".to_string(),
        (false, true) => match s.finding["triage"]["from"].as_str() {
            Some(x @ ("verified" | "needs-runtime")) => x.to_string(),
            _ => "needs-runtime".to_string(),
        },
        _ => return Ok(()),
    };
    if s.gone {
        return set_gone(&app.db, g, &want).map_err(internal);
    }
    crate::deck::tools::set_status(app, &s.dir, s.index, &g.fingerprint, &want, reason).map(|_| ())
}

async fn update(
    State(app): State<Arc<App>>,
    who: Extension<crate::deck::users::Who>,
    Json(r): Json<UpdateReq>,
) -> ApiResult<Json<Value>> {
    api_util::writable(&app)?;
    ids_ok(&r.ids, UPDATE_MAX)?;
    let reason = text("the reason", &r.reason)?;
    let owner = r
        .owner
        .as_deref()
        .map(|o| one_line("owner", o, 80))
        .transpose()?;
    let due = r.due.as_deref().map(|d| day("due", d)).transpose()?;
    let expires = day("expires", r.expires.as_deref().unwrap_or(""))?;
    let note = text("the note", r.note.as_deref().unwrap_or(""))?;
    let to = match r.state.as_deref() {
        None => None,
        Some("closed") => {
            let why = r.resolution.as_deref().unwrap_or("");
            if !RESOLUTIONS.contains(&why) {
                return Err(bad(format!(
                    "say how it was closed: {}",
                    RESOLUTIONS.join(", ")
                )));
            }
            if why != "fixed" && reason.is_empty() {
                return Err(bad(match why {
                    "false-positive" => "say why it is a false alarm: the reason becomes the lesson that stops it coming back",
                    "accepted-risk" => "say why the risk is acceptable, and who decided",
                    _ => "say which finding it is a duplicate of",
                }));
            }
            Some(Now {
                state: "closed".into(),
                resolution: Some(why.to_string()),
                reopened: None,
            })
        }
        Some(s) if STATES.contains(&s) => Some(Now {
            state: s.to_string(),
            ..Default::default()
        }),
        Some(_) => return Err(bad(format!("state is one of {}", STATES.join(", ")))),
    };
    if to.is_none() && owner.is_none() && due.is_none() && note.is_empty() {
        return Err(bad("nothing to change"));
    }

    let (groups, _, _) = load(&app, r.h.as_deref()).await?;
    let by = who.user.clone();
    let (mut done, mut errors, mut tell) = (0usize, vec![], vec![]);
    for id in &r.ids {
        let Some(g) = groups.iter().find(|g| &g.id == id) else {
            errors.push(json!({ "id": id, "error": "no such finding" }));
            continue;
        };
        if let Some(to) = &to {
            if let Err(e) = triage_run(&app, g, to, &reason) {
                errors.push(json!({ "id": id, "error": e.1 }));
                continue;
            }
        }
        let before = now_of(g, &app.findings.get(id)?);
        let rec = app.findings.edit(id, |x| {
            let mut log = |text: String| {
                x.events.push(Event {
                    at: now_iso(),
                    by: by.clone(),
                    text,
                })
            };
            if let Some(o) = owner.as_ref().filter(|o| **o != x.owner) {
                log(if o.is_empty() {
                    "Owner removed".into()
                } else {
                    format!("Given to {}", o)
                });
                x.owner = o.clone();
            }
            if let Some(d) = due.as_ref().filter(|d| **d != x.due) {
                log(if d.is_empty() {
                    "Due date removed".into()
                } else {
                    format!("Due {}", d)
                });
                x.due = d.clone();
            }
            if let Some(to) = &to {
                let how = to.resolution.as_deref().map(resolution_label);
                log(format!(
                    "{}{}{}",
                    state_label(&to.state),
                    how.map(|h| format!(", {}", h)).unwrap_or_default(),
                    if reason.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", reason)
                    }
                ));
                x.state = Some(to.state.clone());
                x.resolution = to.resolution.clone();
                x.reason = if to.state == "closed" {
                    reason.clone()
                } else {
                    String::new()
                };
                x.expires = if to.resolution.as_deref() == Some("accepted-risk") {
                    expires.clone()
                } else {
                    String::new()
                };
                x.seen_runs = g.seen.iter().map(|s| s.run.clone()).collect();
                x.seen_retest = g.retest.as_ref().map(|t| field(t, "at"));
            }
            if !note.is_empty() {
                log(note.clone());
            }
        })?;
        done += 1;
        if let (true, Some(to), Some(t)) = (r.tell_ticket, &to, rec.ticket) {
            if !one_way(&t.kind) && (before.state != to.state || before.resolution != to.resolution)
            {
                tell.push((id.clone(), t, to.clone()));
            }
        }
    }
    let mut warnings = vec![];
    for (id, t, to) in tell {
        if let Err(e) = tell_ticket(&app, &id, &t, &to, &reason).await {
            warnings.push(format!("{}: {}", t.key, e));
        }
    }
    Ok(Json(
        json!({ "updated": done, "errors": errors, "warnings": warnings }),
    ))
}

/// Comment on the ticket, and move it where the connector maps the state
/// (running, review, done: the board's columns).
async fn tell_ticket(
    app: &App,
    id: &str,
    t: &Ticket,
    to: &Now,
    reason: &str,
) -> Result<(), String> {
    let settings = app.settings();
    let c = settings
        .connector(&t.connector)
        .ok_or_else(|| format!("the connector '{}' is gone", t.connector))?;
    let tracker = crate::deck::board::tracker(app, c)?;
    let mut msg = format!("indra: this finding is now {}", state_label(&to.state));
    if let Some(x) = &to.resolution {
        msg.push_str(&format!(" ({})", resolution_label(x)));
    }
    msg.push('.');
    if !reason.is_empty() {
        msg.push_str(&format!("\n\n{}", reason));
    }
    tracker.comment(&t.key, &msg).await?;
    let column = match to.state.as_str() {
        "fixing" => "running",
        "verify" => "review",
        "closed" => "done",
        _ => return Ok(()),
    };
    if let Some(state) = c.states.get(column) {
        tracker.transition(&t.key, state).await?;
        let state = state.clone();
        let _ = app.findings.edit(id, |x| {
            if let Some(t) = x.ticket.as_mut() {
                t.state = state;
                t.done = column == "done";
            }
        });
    }
    Ok(())
}

// ---- tickets ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct TicketReq {
    h: Option<String>,
    ids: Vec<String>,
    connector: String,
    /// Another title (one finding only).
    title: Option<String>,
    /// A note for the team, above the finding's text.
    #[serde(default)]
    note: String,
    /// Show what would be sent; nothing leaves this machine.
    #[serde(default)]
    dry_run: bool,
}

/// The ticket for a finding, or why it gets none.
fn new_ticket(g: &Group, r: &Record, title: &str, note: &str) -> Result<NewTicket, String> {
    if let Some(t) = &r.ticket {
        return Err(format!("it already has a ticket ({})", t.key));
    }
    let (s, f) = (&g.seen[0], &g.seen[0].finding);
    let now = now_of(g, r);
    if now.state == "closed" {
        return Err("it is closed".into());
    }
    if now.state == "new" && !matches!(field(f, "status").as_str(), "verified" | "needs-runtime") {
        return Err("nobody checked it yet: confirm it first".into());
    }
    let rec = crate::publish::record(f, &s.run)?;
    let get = |k: &str| rec[k].as_str().unwrap_or("").to_string();
    let mut body = get("body_markdown");
    if !note.is_empty() {
        body = format!("{}\n\n{}", note, body);
    }
    let fields = [
        ("finding", field(f, "id")),
        ("file", field(f, "file")),
        ("line", field(f, "line")),
        ("class", field(f, "class")),
        ("run", s.run.clone()),
    ];
    Ok(NewTicket {
        title: if title.is_empty() {
            get("title")
        } else {
            title.to_string()
        },
        body,
        severity: get("severity"),
        labels: rec["labels"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        fingerprint: g.fingerprint.clone(),
        fields: fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    })
}

async fn ticket(
    State(app): State<Arc<App>>,
    who: Extension<crate::deck::users::Who>,
    Json(r): Json<TicketReq>,
) -> ApiResult<Json<Value>> {
    if !r.dry_run {
        api_util::writable(&app)?;
    }
    ids_ok(&r.ids, TICKETS_MAX)?;
    let title = one_line("title", r.title.as_deref().unwrap_or(""), 250)?;
    if !title.is_empty() && r.ids.len() > 1 {
        return Err(bad("a title is for one finding"));
    }
    let note = text("the note", &r.note)?;
    let settings = app.settings();
    let c = settings
        .connector(&r.connector)
        .ok_or_else(|| bad(format!("no connector named '{}'", r.connector)))?;
    // Held while tickets are created; a preview need not wait.
    let _one = match r.dry_run {
        true => None,
        false => Some(app.findings.create_lock().await.map_err(bad)?),
    };
    let (groups, _, _) = load(&app, r.h.as_deref()).await?;
    let tracker = match r.dry_run {
        true => None,
        false => Some(crate::deck::board::tracker(&app, c).map_err(bad)?),
    };
    let results = create_tickets(
        &app.findings,
        &groups,
        c,
        tracker.as_ref(),
        &r.ids,
        (&title, &note),
        &who.user,
    )
    .await;
    Ok(Json(json!({ "results": results })))
}

/// Create a ticket for each finding, or link the one it has already. Without
/// a tracker: only what would be sent. The caller holds the create lock.
async fn create_tickets(
    store: &Store,
    groups: &[Group],
    c: &crate::deck::config::ConnectorCfg,
    tracker: Option<&crate::deck::trackers::Tracker<'_>>,
    ids: &[String],
    (title, note): (&str, &str),
    by: &str,
) -> Vec<Value> {
    let mut results = vec![];
    let mut seen = HashSet::new();
    for id in ids.iter().filter(|i| seen.insert(i.as_str())) {
        let Some(g) = groups.iter().find(|g| &g.id == id) else {
            results.push(json!({ "id": id, "ok": false, "error": "no such finding" }));
            continue;
        };
        let rec = match store.get(id) {
            Ok(r) => r,
            Err(e) => {
                results.push(json!({ "id": id, "ok": false, "error": e.1 }));
                continue;
            }
        };
        let t = match new_ticket(g, &rec, title, note) {
            Ok(t) => t,
            Err(e) => {
                results.push(json!({ "id": id, "ok": false, "error": e }));
                continue;
            }
        };
        let Some(tracker) = tracker else {
            results.push(json!({ "id": id, "ok": true, "title": t.title, "body": t.body, "severity": t.severity }));
            continue;
        };
        // A ticket made earlier (here, or by the sh-publish skill) is
        // linked. When the search fails nothing is created: better no
        // ticket than a second one.
        let made = match tracker.find(&g.fingerprint).await {
            Ok(Some(x)) => Ok((x, true)),
            Ok(None) => tracker.create(&t).await.map(|x| (x, false)),
            Err(e) => Err(format!("could not look for an existing ticket: {}", e)),
        };
        let (x, existed) = match made {
            Ok(x) => x,
            Err(e) => {
                results.push(json!({ "id": id, "ok": false, "error": e }));
                continue;
            }
        };
        let was_new = now_of(g, &rec).state == "new";
        let saved = store.edit(id, |rec| {
            let name = if one_way(&c.kind) {
                c.name.as_str()
            } else {
                kind_name(&c.kind)
            };
            rec.events.push(Event {
                at: now_iso(),
                by: by.to_string(),
                text: format!(
                    "Ticket {} {} {}",
                    x.key,
                    if existed { "found in" } else { "created in" },
                    name
                ),
            });
            rec.ticket = Some(Ticket {
                connector: c.name.clone(),
                kind: c.kind.clone(),
                key: x.key.clone(),
                url: x.url.clone(),
                state: x.state.clone(),
                done: false,
            });
            if rec.owner.is_empty() {
                rec.owner = c.team.clone().unwrap_or_default();
            }
            // Sending it to a team says it is real.
            if was_new {
                rec.state = Some("confirmed".into());
                rec.seen_runs = g.seen.iter().map(|s| s.run.clone()).collect();
                rec.seen_retest = g.retest.as_ref().map(|t| field(t, "at"));
            }
        });
        results.push(match saved {
            Ok(rec) => json!({ "id": id, "ok": true, "existed": existed, "ticket": rec.ticket }),
            // It exists in the tracker: say so, or it would be lost.
            Err(e) => json!({ "id": id, "ok": false, "error": format!("created {} but could not save the link: {}", x.key, e.1) }),
        });
    }
    results
}

// ---- for `indra mcp` ------------------------------------------------------------------

/// The same findings, for an agent in any MCP client (see `mcp.rs`). It reads
/// them and creates tickets; people move and close them in the console.
pub(crate) struct ForAgents {
    settings: crate::deck::config::Settings,
    store: Store,
}

impl ForAgents {
    pub(crate) fn open(settings: crate::deck::config::Settings) -> ForAgents {
        let db = Db::at(&settings.data_dir);
        let store = Store::open(db, settings.data_dir.clone());
        ForAgents { settings, store }
    }

    fn groups(&self, harness: Option<&str>) -> Result<Vec<Group>, String> {
        let h = match harness {
            Some(n) => self.settings.harnesses.iter().find(|h| h.name == n),
            None => self.settings.harnesses.first(),
        }
        .ok_or("no such harness")?;
        Ok(collect(h, &self.store.db, &self.settings.data_dir)?.0)
    }

    /// One finding by its id, or by the name a review gave it when only one
    /// has that name.
    fn one<'a>(&self, groups: &'a [Group], id: &str) -> Result<&'a Group, String> {
        if let Some(g) = groups.iter().find(|g| g.id == id) {
            return Ok(g);
        }
        let hits: Vec<&Group> = groups
            .iter()
            .filter(|g| g.fingerprint == id || field(&g.seen[0].finding, "id") == id)
            .collect();
        match hits[..] {
            [g] => Ok(g),
            [] => Err(format!("no finding '{}': see list_findings", id)),
            _ => Err(format!(
                "{} findings are called '{}': use the id from list_findings",
                hits.len(),
                id
            )),
        }
    }

    pub(crate) fn list(&self, args: &Value) -> Result<String, String> {
        let want = |k: &str| args[k].as_str().filter(|v| !v.is_empty());
        let state = want("state").unwrap_or("open");
        if state != "open" && !STATES.contains(&state) {
            return Err(format!("state must be open, {}", STATES.join(", ")));
        }
        let kept = self.store.all().map_err(|e| e.1)?;
        let none = Record::default();
        let mut all: Vec<Value> = self
            .groups(want("harness"))?
            .iter()
            .map(|g| brief(g, kept.get(&g.id).unwrap_or(&none), &[]))
            .filter(|f| match state {
                "open" => f["state"] != "closed",
                s => f["state"] == s,
            })
            .filter(|f| want("severity").is_none_or(|s| f["severity"] == s))
            .filter(|f| {
                want("project").is_none_or(|p| f["target"]["name"] == p || f["target"]["path"] == p)
            })
            .collect();
        let rank = |f: &Value| {
            ["critical", "high", "medium", "low"]
                .iter()
                .position(|s| f["severity"] == *s)
                .unwrap_or(4)
        };
        all.sort_by_key(rank);
        let total = all.len();
        all.truncate(100);
        let keep = [
            "id", "finding", "title", "severity", "class", "file", "line", "state", "owner", "due",
            "overdue",
        ];
        let rows: Vec<Value> = all
            .iter()
            .map(|f| {
                let mut o: serde_json::Map<String, Value> = keep
                    .iter()
                    .map(|k| (k.to_string(), f[*k].clone()))
                    .collect();
                o.insert("project".into(), f["target"]["path"].clone());
                o.insert("ticket".into(), f["ticket"]["key"].clone());
                Value::Object(o)
            })
            .collect();
        let to: Vec<Value> = self
            .settings
            .connectors
            .iter()
            .map(|c| json!({ "name": c.name, "kind": c.kind, "team": c.team }))
            .collect();
        serde_json::to_string_pretty(
            &json!({ "total": total, "shown": rows.len(), "findings": rows, "connectors": to }),
        )
        .map_err(|e| e.to_string())
    }

    pub(crate) fn get(&self, args: &Value) -> Result<String, String> {
        let groups = self.groups(args["harness"].as_str())?;
        let g = self.one(&groups, args["id"].as_str().ok_or("id is required")?)?;
        let kept = self.store.all().map_err(|e| e.1)?;
        let mut out = full(g, kept.get(&g.id).unwrap_or(&Record::default()), &[]);
        out["related"] = near(&self.store.db, &groups, &kept, g)?;
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
    }

    /// The tracker for a finding: the one asked for, the only one, or the
    /// one of the team that owns it.
    fn goes_to(
        &self,
        asked: Option<&str>,
        owner: &str,
    ) -> Result<&crate::deck::config::ConnectorCfg, String> {
        let all = &self.settings.connectors;
        let names = || {
            all.iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match (asked, &all[..]) {
            (_, []) => Err(
                "no ticket tracker is connected: add one in the console, Settings > Connectors"
                    .into(),
            ),
            (Some(n), _) => self
                .settings
                .connector(n)
                .ok_or_else(|| format!("no connector named '{}', only {}", n, names())),
            (None, [c]) => Ok(c),
            (None, _) => all
                .iter()
                .find(|c| !owner.is_empty() && c.team.as_deref() == Some(owner))
                .ok_or_else(|| format!("connector is required: one of {}", names())),
        }
    }

    pub(crate) async fn ticket(&self, args: &Value) -> Result<String, String> {
        let dry = args["dry_run"].as_bool().unwrap_or(false);
        if self.settings.read_only && !dry {
            return Err("indra is set to read-only (indra.toml): it creates no tickets".into());
        }
        let said = |k: &str| args[k].as_str().unwrap_or("");
        let title = one_line("title", said("title"), 250).map_err(|e| e.1)?;
        let note = text("the note", said("note")).map_err(|e| e.1)?;
        let groups = self.groups(args["harness"].as_str())?;
        let g = self.one(&groups, args["id"].as_str().ok_or("id is required")?)?;
        let c = self.goes_to(
            args["connector"].as_str(),
            &self.store.get(&g.id).map_err(|e| e.1)?.owner,
        )?;
        let vault = crate::deck::secrets::Vault::open(self.settings.data_dir.join("secrets"));
        let (_one, tracker) = match dry {
            true => (None, None),
            false => (
                Some(self.store.create_lock().await?),
                Some(crate::deck::board::tracker_with(&self.settings, &vault, c)?),
            ),
        };
        let made = create_tickets(
            &self.store,
            &groups,
            c,
            tracker.as_ref(),
            std::slice::from_ref(&g.id),
            (&title, &note),
            "indra mcp",
        )
        .await;
        let x = made.first().ok_or("nothing was created")?;
        if x["ok"] != true {
            return Err(format!("no ticket: {}", field(x, "error")));
        }
        if dry {
            return Ok(format!(
                "Nothing was sent. {} would get:\n\n# {}\n\n{}",
                c.name,
                field(x, "title"),
                field(x, "body")
            ));
        }
        Ok(format!(
            "{} {} in {}. {}",
            if x["existed"] == true {
                "Linked the ticket that exists already:"
            } else {
                "Created"
            },
            field(&x["ticket"], "key"),
            c.name,
            field(&x["ticket"], "url")
        )
        .trim_end()
        .to_string())
    }
}

fn kind_name(k: &str) -> &str {
    match k {
        "jira" => "Jira",
        "github" => "GitHub",
        "clickup" => "ClickUp",
        "linear" => "Linear",
        x => x,
    }
}

#[derive(Deserialize)]
struct LinkReq {
    h: Option<String>,
    id: String,
    /// Both empty: unlink (the ticket itself stays as it is).
    #[serde(default)]
    connector: String,
    #[serde(default)]
    key: String,
}

async fn link(
    State(app): State<Arc<App>>,
    who: Extension<crate::deck::users::Who>,
    Json(r): Json<LinkReq>,
) -> ApiResult<Json<Value>> {
    api_util::writable(&app)?;
    let (groups, _, _) = load(&app, r.h.as_deref()).await?;
    let g = groups
        .iter()
        .find(|g| g.id == r.id)
        .ok_or_else(no_finding)?;
    let key = one_line("the ticket's key", &key_from(&r.key), 120)?;
    let ticket = if key.is_empty() {
        None
    } else {
        let settings = app.settings();
        let c = settings
            .connector(&r.connector)
            .ok_or_else(|| bad(format!("no connector named '{}'", r.connector)))?;
        let t = crate::deck::board::tracker(&app, c).map_err(bad)?;
        // Asking for it also shows that it exists.
        let (x, done) = t.status(&key).await.map_err(bad)?;
        Some(Ticket {
            connector: c.name.clone(),
            kind: c.kind.clone(),
            key: x.key,
            url: x.url,
            state: x.state,
            done,
        })
    };
    let rec = app.findings.edit(&g.id, |x| {
        let text = match (&ticket, &x.ticket) {
            (Some(t), _) => format!("Linked to {}", t.key),
            (None, Some(t)) => format!("Ticket {} unlinked", t.key),
            (None, None) => return,
        };
        x.events.push(Event {
            at: now_iso(),
            by: who.user.clone(),
            text,
        });
        x.ticket = ticket;
    })?;
    Ok(Json(json!({ "ticket": rec.ticket })))
}

#[derive(Deserialize)]
struct SyncReq {
    h: Option<String>,
}

async fn sync(State(app): State<Arc<App>>, Json(r): Json<SyncReq>) -> ApiResult<Json<Value>> {
    api_util::writable(&app)?;
    let (groups, _, _) = load(&app, r.h.as_deref()).await?;
    let settings = app.settings();
    let (mut checked, mut moved, mut errors) = (0usize, 0usize, vec![]);
    let mut kept = app.findings.all()?;
    let jobs: Vec<(&Group, Ticket)> = groups
        .iter()
        .filter_map(|g| {
            let rec = kept.remove(&g.id)?;
            let open = now_of(g, &rec).state != "closed";
            let t = rec.ticket.filter(|t| open && !one_way(&t.kind))?;
            Some((g, t))
        })
        .collect();
    for part in jobs.chunks(6) {
        let asked = futures_util::future::join_all(part.iter().map(|(_, t)| {
            let (app, settings) = (&app, &settings);
            async move {
                let c = settings
                    .connector(&t.connector)
                    .ok_or_else(|| format!("the connector '{}' is gone", t.connector))?;
                crate::deck::board::tracker(app, c)?.status(&t.key).await
            }
        }))
        .await;
        for ((g, t), got) in part.iter().zip(asked) {
            let (x, done) = match got {
                Ok(v) => v,
                Err(e) => {
                    errors.push(format!("{}: {}", t.key, e));
                    continue;
                }
            };
            checked += 1;
            if x.state == t.state && done == t.done {
                continue;
            }
            // Only when it turns done: a person who moved the finding back
            // afterwards is not overruled by the next sync.
            let now = now_of(g, &app.findings.get(&g.id)?);
            let finish =
                done && !t.done && matches!(now.state.as_str(), "confirmed" | "fixing" | "new");
            app.findings.edit(&g.id, |rec| {
                // Linked to another ticket while this one was asked for.
                let Some(k) = rec.ticket.as_mut().filter(|k| k.key == t.key) else {
                    return;
                };
                k.state = x.state.clone();
                k.done = done;
                if finish {
                    rec.state = Some("verify".into());
                    rec.seen_runs = g.seen.iter().map(|s| s.run.clone()).collect();
                    rec.seen_retest = g.retest.as_ref().map(|t| field(t, "at"));
                }
                rec.events.push(Event {
                    at: now_iso(),
                    by: kind_name(&t.kind).to_string(),
                    text: format!(
                        "{} is now {}{}",
                        t.key,
                        x.state,
                        if finish {
                            ": check that it is fixed"
                        } else {
                            ""
                        }
                    ),
                });
            })?;
            moved += usize::from(finish);
        }
    }
    if checked == 0 && !errors.is_empty() {
        return Err(ApiError(StatusCode::BAD_GATEWAY, errors.join("; ")));
    }
    Ok(Json(
        json!({ "checked": checked, "to_verify": moved, "errors": errors }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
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

    fn finding(id: &str, title: &str, sev: &str, status: &str) -> Value {
        json!({ "id": id, "title": title, "severity": sev, "status": status, "class": "sqli",
            "file": format!("app/{}.py", id), "line": 7, "why_it_matters": "data leaks",
            "mitigation": "bind it", "payload": "' OR 1=1 -- secret", "evidence": "reads q raw" })
    }

    fn run(fx: &Fx, name: &str, list: &[Value]) {
        let t: String = list.iter().map(|f| format!("{}\n", f)).collect();
        w(
            &fx.target
                .join(".security-harness")
                .join(name)
                .join("verified.jsonl"),
            &t,
        );
    }

    /// A target with one run of three findings, and the connectors given.
    fn fixture(read_only: bool, connectors: &str) -> Fx {
        let dir = std::env::temp_dir().join(format!(
            "indra-findings-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        w(&dir.join("target/app/a.py"), "x = 1\n");
        let target = std::fs::canonicalize(dir.join("target")).unwrap();
        let q = |p: &Path| p.display().to_string().replace('\\', "/");
        let cfg = dir.join("indra.toml");
        w(
            &cfg,
            &format!(
                "builtins = false\n\n[[harness]]\nname = \"t\"\nroot = \"{0}\"\ntargets = [\"{0}\"]\nruns = \".security-harness/run-*\"\nfindings = [\"verified.jsonl\", \"findings.jsonl\"]\n{1}",
                q(&target),
                connectors
            ),
        );
        let mut s = crate::deck::config::load(crate::deck::config::LoadOptions {
            config: Some(cfg),
            targets: vec![],
            bind: None,
            read_only,
            cwd: dir.clone(),
        })
        .unwrap();
        s.data_dir = dir.join("data");
        let fx = Fx {
            dir,
            target,
            app: App::new(s, TOKEN.into(), true),
        };
        run(
            &fx,
            "run-20261201-100000",
            &[
                finding("a", "SQL injection", "high", "verified"),
                finding("b", "Weak hash", "low", "needs-runtime"),
                finding("c", "Noise", "medium", "false-positive"),
            ],
        );
        fx
    }

    async fn call(fx: &Fx, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "127.0.0.1:7878")
            .header("authorization", format!("Bearer {}", TOKEN));
        let body = if body.is_null() {
            Body::empty()
        } else {
            b = b.header("content-type", "application/json");
            Body::from(body.to_string())
        };
        let res = crate::deck::web::router(fx.app.clone())
            .oneshot(b.body(body).unwrap())
            .await
            .unwrap();
        let st = res.status().as_u16();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
        (st, v)
    }

    async fn rows(fx: &Fx) -> BTreeMap<String, Value> {
        let (st, v) = call(fx, "GET", "/api/findings", Value::Null).await;
        assert_eq!(st, 200, "{}", v);
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (field(f, "finding"), f.clone()))
            .collect()
    }

    fn rec(state: &str, resolution: Option<&str>) -> Record {
        Record {
            state: Some(state.into()),
            resolution: resolution.map(str::to_string),
            seen_runs: vec!["run-1".into()],
            ..Default::default()
        }
    }

    #[test]
    fn the_state_follows_what_happened_since() {
        let e = |r: &Record, st: &str, tri: bool, runs: &[&str], t: Option<&Value>| {
            effective(r, st, tri, runs, t, "2027-01-02")
        };
        let none = Record::default();
        assert_eq!(e(&none, "verified", false, &["run-1"], None).state, "new");
        assert_eq!(
            e(&none, "verified", true, &["run-1"], None).state,
            "confirmed"
        );
        let n = e(&none, "false-positive", false, &["run-1"], None);
        assert_eq!(
            (n.state.as_str(), n.resolution.as_deref()),
            ("closed", Some("false-positive"))
        );

        // Fixed, and a newer run reports it again.
        let fixed = rec("closed", Some("fixed"));
        assert_eq!(
            e(&fixed, "verified", false, &["run-1"], None).state,
            "closed"
        );
        let n = e(&fixed, "verified", false, &["run-2", "run-1"], None);
        assert_eq!(n.state, "confirmed");
        assert!(n.reopened.unwrap().contains("run-2"));
        // The other reasons stay closed when it is seen again.
        for why in ["false-positive", "accepted-risk", "duplicate"] {
            let r = rec("closed", Some(why));
            assert_eq!(
                e(&r, "verified", false, &["run-2"], None).state,
                "closed",
                "{}",
                why
            );
        }

        // A retest after the decision counts; one before it does not.
        let bad = json!({ "verdict": "reproducible", "at": "2027-01-01T00:00:00Z" });
        assert_eq!(
            e(&fixed, "verified", false, &["run-1"], Some(&bad)).state,
            "confirmed"
        );
        assert_eq!(
            e(
                &rec("verify", None),
                "verified",
                false,
                &["run-1"],
                Some(&bad)
            )
            .state,
            "confirmed"
        );
        let mut known = fixed.clone();
        known.seen_retest = Some("2027-01-01T00:00:00Z".into());
        assert_eq!(
            e(&known, "verified", false, &["run-1"], Some(&bad)).state,
            "closed"
        );
        // A good retest does not close it: a person does.
        let good = json!({ "verdict": "fixed", "at": "2027-01-01T00:00:00Z" });
        assert_eq!(
            e(
                &rec("verify", None),
                "verified",
                false,
                &["run-1"],
                Some(&good)
            )
            .state,
            "verify"
        );

        // A risk is accepted up to and including its day.
        let mut risk = rec("closed", Some("accepted-risk"));
        risk.expires = "2027-01-02".into();
        assert_eq!(
            e(&risk, "verified", false, &["run-1"], None).state,
            "closed"
        );
        risk.expires = "2027-01-01".into();
        assert_eq!(
            e(&risk, "verified", false, &["run-1"], None).state,
            "confirmed"
        );
        // Called a false alarm on the run's page meanwhile.
        assert_eq!(
            e(
                &rec("fixing", None),
                "false-positive",
                true,
                &["run-1"],
                None
            )
            .state,
            "closed"
        );
    }

    #[test]
    fn small_parts() {
        let p = Path::new("/nope");
        assert_eq!(run_time("run-19700102-000001", p), 86_401);
        assert_eq!(
            format_unix(run_time("pr-20261231-101500-x", p)),
            "2026-12-31T10:15:00Z"
        );
        assert_eq!(run_time("run-1", p), 0);
        assert_eq!(
            run_time("r\u{e9}sum\u{e9}-20261231-101500", p),
            run_time("20261231-101500", p)
        );
        for (v, k) in [
            ("#12", "12"),
            (" SEC-9 ", "SEC-9"),
            ("https://x.atlassian.net/browse/SEC-9?a=1", "SEC-9"),
            ("https://github.com/o/r/issues/12#c", "12"),
            ("https://linear.app/w/issue/ENG-3/fix-it", "ENG-3"),
            ("https://app.clickup.com/t/86abc", "86abc"),
            ("https://x.com", ""),
        ] {
            assert_eq!(key_from(v), k, "{}", v);
        }
        assert!(day("due", "2027-01-31").is_ok() && day("due", "").is_ok());
        assert!(day("due", "31.01.2027").is_err() && day("due", "2027-13-01").is_err());
    }

    #[tokio::test]
    async fn a_finding_goes_through_its_life() {
        let fx = fixture(false, "");
        let r = rows(&fx).await;
        assert_eq!(r.len(), 3);
        assert_eq!(r["a"]["state"], "new");
        assert_eq!(r["a"]["target"]["index"], 0);
        assert_eq!(r["c"]["resolution"], "false-positive");
        let id = field(&r["a"], "id");

        // Seen by a newer run: still one finding, seen twice.
        run(
            &fx,
            "run-20261202-100000",
            &[finding("a", "SQL injection", "high", "verified")],
        );
        let r = rows(&fx).await;
        assert_eq!(r.len(), 3);
        assert_eq!(r["a"]["times"], 2);
        assert_eq!(r["a"]["run"]["name"], "run-20261202-100000");
        assert_eq!(r["b"]["missing"], true);

        let up = |v: Value| {
            let mut b = json!({ "ids": [id] });
            for (k, x) in v.as_object().unwrap() {
                b[k] = x.clone();
            }
            b
        };
        let post = |v: Value| call(&fx, "POST", "/api/findings/update", v);
        let (st, v) = post(up(
            json!({ "state": "fixing", "owner": "Payments", "due": "2020-01-01" }),
        ))
        .await;
        assert_eq!((st, &v["updated"]), (200, &json!(1)), "{}", v);
        let r = rows(&fx).await;
        assert_eq!(
            (&r["a"]["state"], &r["a"]["owner"], &r["a"]["overdue"]),
            (&json!("fixing"), &json!("Payments"), &json!(true))
        );

        // What is refused changes nothing.
        for bad in [
            json!({ "state": "closed" }),
            json!({ "state": "closed", "resolution": "false-positive" }),
            json!({ "state": "gone" }),
            json!({ "due": "soon" }),
            json!({ "owner": "a\nb" }),
            json!({}),
        ] {
            assert_eq!(post(up(bad.clone())).await.0, 400, "{}", bad);
        }
        assert_eq!(post(json!({ "ids": [], "state": "new" })).await.0, 400);
        let (_, v) = post(json!({ "ids": ["nope"], "state": "new" })).await;
        assert_eq!(
            (&v["updated"], v["errors"].as_array().unwrap().len()),
            (&json!(0), 1)
        );

        // Closed as fixed, then found again: open, and it says why.
        post(up(json!({ "state": "closed", "resolution": "fixed" }))).await;
        assert_eq!(rows(&fx).await["a"]["state"], "closed");
        run(
            &fx,
            "run-20261203-100000",
            &[finding("a", "SQL injection", "high", "verified")],
        );
        let r = rows(&fx).await;
        assert_eq!(r["a"]["state"], "confirmed");
        assert!(field(&r["a"], "reopened").contains("run-20261203-100000"));

        // A false alarm goes to the run and the lessons, and can be undone.
        let (_, v) = post(up(json!({ "state": "closed", "resolution": "false-positive", "reason": "the ORM binds it" }))).await;
        assert_eq!(v["updated"], 1, "{}", v);
        let file = fx
            .target
            .join(".security-harness/run-20261203-100000/verified.jsonl");
        let on_disk = || {
            serde_json::from_str::<Value>(std::fs::read_to_string(&file).unwrap().trim()).unwrap()
        };
        assert_eq!(on_disk()["status"], "false-positive");
        assert_eq!(on_disk()["payload"], "' OR 1=1 -- secret");
        post(up(json!({ "state": "confirmed" }))).await;
        assert_eq!(on_disk()["status"], "verified");
        assert_eq!(rows(&fx).await["a"]["state"], "confirmed");

        // The item has the details and everything that happened.
        let (st, v) = call(
            &fx,
            "GET",
            &format!("/api/findings/item?id={}", id),
            Value::Null,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(v["detail"]["mitigation"], "bind it");
        assert_eq!(v["seen"].as_array().unwrap().len(), 3);
        let log: Vec<String> = v["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| field(e, "text"))
            .collect();
        assert!(log.iter().any(|t| t == "Given to Payments"), "{:?}", log);
        assert!(
            log.iter()
                .any(|t| t == "Closed, false alarm: the ORM binds it"),
            "{:?}",
            log
        );
        assert_eq!(log.last().unwrap(), "Found by run-20261201-100000");
        assert_eq!(
            call(&fx, "GET", "/api/findings/item?id=x", Value::Null)
                .await
                .0,
            404
        );

        // It is all there after a restart.
        let data = fx.dir.join("data");
        let again = Store::open(Db::another(&data), data);
        assert_eq!(again.get(&id).unwrap().owner, "Payments");
        let (_, v) = call(&fx, "GET", "/api/findings?counts=1", Value::Null).await;
        assert!(v["findings"].is_null());
        assert_eq!(
            (
                &v["counts"]["new"],
                &v["counts"]["confirmed"],
                &v["counts"]["closed"]
            ),
            (&json!(1), &json!(1), &json!(1))
        );
    }

    #[test]
    fn two_programs_share_the_store() {
        let dir = std::env::temp_dir().join(format!("indra-findings-two-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = Store::open(Db::open(&dir).unwrap(), dir.clone());
        let b = Store::open(Db::another(&dir), dir.clone());
        a.edit("x", |r| r.owner = "me".into()).unwrap();
        assert_eq!(b.get("x").unwrap().owner, "me");
        // Each keeps what the other wrote, also when both write at once.
        std::thread::scope(|s| {
            for (st, who) in [(&a, "a"), (&b, "b")] {
                s.spawn(move || {
                    for i in 0..40 {
                        st.edit(&format!("{}{}", who, i), |r| r.owner = who.into())
                            .unwrap();
                        st.edit("both", |r| {
                            r.events.push(Event {
                                text: who.into(),
                                ..Default::default()
                            })
                        })
                        .unwrap();
                    }
                });
            }
        });
        assert_eq!((a.all().unwrap().len(), b.all().unwrap().len()), (82, 82));
        assert_eq!(a.get("both").unwrap().events.len(), 80);
        drop((a, b));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn findings_live_in_the_graph() {
        let fx = fixture(false, "");
        let all = rows(&fx).await;
        let (a, b) = (field(&all["a"], "id"), field(&all["b"], "id"));
        // The same file as `a`, in a second run.
        let mut near = finding("d", "Another one", "low", "verified");
        near["file"] = json!("app/a.py");
        run(&fx, "run-20261202-100000", &[near]);
        let up = json!({ "ids": [a], "owner": "Payments", "state": "fixing" });
        call(&fx, "POST", "/api/findings/update", up).await;
        let get = format!("/api/findings/item?id={}", a);
        let (_, v) = call(&fx, "GET", &get, Value::Null).await;
        let why = |v: &Value| -> Vec<(String, String)> {
            let l = v["related"].as_array().unwrap();
            l.iter()
                .map(|x| (field(x, "title"), field(x, "why")))
                .collect()
        };
        assert_eq!(why(&v)[0], ("Another one".into(), "same file".into()));
        assert_eq!(why(&v)[1].1, "same kind of problem");
        let [nodes, edges, _] = fx.app.db.counts().unwrap();
        assert_eq!(
            (nodes["run"], nodes["finding"], nodes["project"]),
            (2, 4, 1)
        );
        assert_eq!((edges["found_in"], edges["owned_by"]), (4, 1));

        // A run that reports less is read again, and nothing is left behind.
        run(
            &fx,
            "run-20261202-100000",
            &[finding("e", "Only this", "low", "verified")],
        );
        let now = rows(&fx).await;
        assert!(now.contains_key("e") && !now.contains_key("d"));
        assert_eq!(now.len(), 4);

        // Somebody deletes the runs: the findings and their state stay.
        std::fs::remove_dir_all(fx.target.join(".security-harness")).unwrap();
        let now = rows(&fx).await;
        assert_eq!(now.len(), 4);
        assert_eq!(now["a"]["state"], "fixing");
        assert_eq!(now["a"]["run"]["gone"], true);
        let (_, v) = call(&fx, "GET", &get, Value::Null).await;
        assert_eq!(v["detail"]["mitigation"], "bind it");
        // They can still be closed as a false alarm, and opened again.
        let set = |state: &str, why: Value| json!({ "ids": [b], "state": state, "resolution": why, "reason": "safe here" });
        for (body, want) in [
            (set("closed", json!("false-positive")), "closed"),
            (set("confirmed", Value::Null), "confirmed"),
        ] {
            let (_, r) = call(&fx, "POST", "/api/findings/update", body).await;
            assert_eq!(r["updated"], 1, "{}", r);
            assert_eq!(rows(&fx).await["b"]["state"], want);
        }
    }

    #[tokio::test]
    async fn read_only_reads() {
        let fx = fixture(true, "");
        let id = field(&rows(&fx).await["a"], "id");
        let b = json!({ "ids": [id], "state": "fixing" });
        assert_eq!(call(&fx, "POST", "/api/findings/update", b).await.0, 403);
        let b = json!({ "id": id });
        assert_eq!(call(&fx, "POST", "/api/findings/link", b).await.0, 403);
        assert_eq!(
            call(&fx, "POST", "/api/findings/sync", json!({})).await.0,
            403
        );
        // No token, no answer.
        let res = crate::deck::web::router(fx.app.clone())
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/findings")
                    .header("host", "127.0.0.1:7878")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 401);
    }

    #[tokio::test]
    async fn tickets_are_created_once_and_followed() {
        if crate::deck::config::which("curl").is_none() {
            return;
        }
        use axum::extract::Path as P;
        // A stand-in for Jira that remembers what it was sent.
        let sent: Arc<Mutex<Vec<Value>>> = Default::default();
        let state: Arc<Mutex<(&str, &str)>> = Arc::new(Mutex::new(("To Do", "new")));
        let (s1, s2, st) = (sent.clone(), sent.clone(), state.clone());
        let jira = Router::new()
            .route("/rest/api/3/search/jql", get(|| async { Json(json!({ "issues": [] })) }))
            .route("/rest/api/3/issue", post(move |Json(b): Json<Value>| {
                let sent = s1.clone();
                async move {
                    let mut s = sent.lock().unwrap();
                    s.push(b);
                    Json(json!({ "key": format!("SEC-{}", s.len()) }))
                }
            }))
            .route("/rest/api/3/issue/{key}", get(move |P(k): P<String>| {
                let (a, b) = *st.lock().unwrap();
                async move { Json(json!({ "key": k, "fields": { "summary": "x", "status": { "name": a, "statusCategory": { "key": b } } } })) }
            }))
            .route("/hook", post(move |Json(b): Json<Value>| {
                s2.lock().unwrap().push(b);
                async { Json(json!({ "ref": { "id": 77, "web": "https://desk.example/77" } })) }
            }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, jira).await.unwrap() });
        let fx = fixture(false, &format!(
            "\n[[connector]]\nname = \"j\"\nkind = \"jira\"\nurl = \"{0}\"\nproject = \"SEC\"\nemail = \"me@x.com\"\ntoken = \"secret:jt\"\nteam = \"Payments\"\nlabels = [\"appsec\"]\n\n[[connector]]\nname = \"desk\"\nkind = \"custom\"\nurl = \"{0}/hook\"\nbody = '{{\"summary\": \"{{title}}\", \"text\": \"{{body}}\", \"where\": \"{{file}}:{{line}}\"}}'\nkey_path = \"/ref/id\"\nurl_path = \"/ref/web\"\n",
            url
        ));
        let r = rows(&fx).await;
        let (a, b, c) = (
            field(&r["a"], "id"),
            field(&r["b"], "id"),
            field(&r["c"], "id"),
        );
        let t = |v: Value| call(&fx, "POST", "/api/findings/ticket", v);

        // A preview sends nothing and needs no token.
        let (st, v) =
            t(json!({ "ids": [a], "connector": "j", "dry_run": true, "note": "please" })).await;
        assert_eq!(st, 200, "{}", v);
        let body = field(&v["results"][0], "body");
        assert!(
            body.starts_with("please") && body.contains("bind it") && !body.contains("1=1"),
            "{}",
            body
        );
        assert!(sent.lock().unwrap().is_empty());
        // Without the token nothing is created either.
        assert_eq!(t(json!({ "ids": [a], "connector": "j" })).await.0, 400);
        assert_eq!(t(json!({ "ids": [a], "connector": "nope" })).await.0, 400);
        fx.app
            .procs
            .vault()
            .set(
                "jt",
                crate::deck::secrets::Change {
                    value: Some("tok".into()),
                    profiles: Some(vec!["connector:j".into()]),
                    ..Default::default()
                },
            )
            .unwrap();

        // Twice the same id, and a false alarm: one ticket.
        let (_, v) = t(json!({ "ids": [a, a, c], "connector": "j" })).await;
        assert_eq!(v["results"][0]["ticket"]["key"], "SEC-1", "{}", v);
        assert_eq!(v["results"][1]["ok"], false);
        assert_eq!(v["results"].as_array().unwrap().len(), 2);
        {
            let s = sent.lock().unwrap();
            assert_eq!(s.len(), 1);
            assert!(!s[0].to_string().contains("1=1"));
            let labels = s[0]["fields"]["labels"].to_string();
            assert!(
                labels.contains("appsec") && labels.contains("indra-fp-"),
                "{}",
                labels
            );
        }
        let (_, v) = t(json!({ "ids": [a], "connector": "j" })).await;
        assert!(field(&v["results"][0], "error").contains("already has a ticket"));
        let row = rows(&fx).await["a"].clone();
        assert_eq!(
            (&row["state"], &row["owner"]),
            (&json!("confirmed"), &json!("Payments"))
        );
        assert_eq!(row["ticket"]["url"], format!("{}/browse/SEC-1", url));

        // A tracker of one's own.
        let (_, v) = t(json!({ "ids": [b], "connector": "desk", "title": "Hash" })).await;
        assert_eq!(v["results"][0]["ticket"]["key"], "77", "{}", v);
        assert_eq!(v["results"][0]["ticket"]["url"], "https://desk.example/77");
        assert_eq!(sent.lock().unwrap()[1]["summary"], "Hash");
        assert_eq!(sent.lock().unwrap()[1]["where"], "app/b.py:7");

        // The same for an agent, through `indra mcp`: it sees what the
        // console did, and the console sees what it does.
        let f = ForAgents::open((*fx.app.settings()).clone());
        let v: Value = serde_json::from_str(&f.list(&json!({})).unwrap()).unwrap();
        let seen: Vec<(String, String)> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (field(x, "id"), field(x, "ticket")))
            .collect();
        assert!(seen.contains(&(a.clone(), "SEC-1".into())), "{}", v);
        assert_eq!(v["connectors"][0]["name"], "j");
        assert!(f.list(&json!({ "state": "nope" })).is_err());
        let one = f.get(&json!({ "id": a })).unwrap();
        assert!(one.contains("bind it") && one.contains("Ticket SEC-1 created in Jira"));
        let again = f.ticket(&json!({ "id": a, "connector": "j" })).await;
        assert!(again.unwrap_err().contains("already has a ticket"));
        // Two trackers and no owner: it has to say which.
        fx.app
            .findings
            .edit(&b, |r| {
                r.ticket = None;
                r.owner.clear()
            })
            .unwrap();
        let e = f.ticket(&json!({ "id": b })).await.unwrap_err();
        assert!(e.contains("one of j, desk"), "{}", e);
        let before = sent.lock().unwrap().len();
        let dry = f
            .ticket(&json!({ "id": b, "connector": "desk", "dry_run": true }))
            .await
            .unwrap();
        assert!(dry.starts_with("Nothing was sent"), "{}", dry);
        assert_eq!(sent.lock().unwrap().len(), before);
        let made = f.ticket(&json!({ "id": b, "connector": "desk" })).await;
        assert_eq!(made.unwrap(), "Created 77 in desk. https://desk.example/77");
        assert_eq!(rows(&fx).await["b"]["ticket"]["key"], "77");

        // Done in the tracker: to verify, once.
        let sync = || call(&fx, "POST", "/api/findings/sync", json!({}));
        let (_, v) = sync().await;
        assert_eq!(
            (&v["checked"], &v["to_verify"]),
            (&json!(1), &json!(0)),
            "{}",
            v
        );
        *state.lock().unwrap() = ("Done", "done");
        assert_eq!(sync().await.1["to_verify"], 1);
        assert_eq!(rows(&fx).await["a"]["state"], "verify");
        let back = json!({ "ids": [a], "state": "fixing" });
        call(&fx, "POST", "/api/findings/update", back).await;
        assert_eq!(sync().await.1["to_verify"], 0);
        assert_eq!(rows(&fx).await["a"]["state"], "fixing");

        // Unlinked, then linked by hand from its address.
        let lk = |v: Value| call(&fx, "POST", "/api/findings/link", v);
        assert!(lk(json!({ "id": a })).await.1["ticket"].is_null());
        let (_, v) =
            lk(json!({ "id": a, "connector": "j", "key": "https://x.atlassian.net/browse/SEC-5" }))
                .await;
        assert_eq!(
            (&v["ticket"]["key"], &v["ticket"]["done"]),
            (&json!("SEC-5"), &json!(true)),
            "{}",
            v
        );
    }
}
