//! `/api/deps/*`: the API of the Dependencies page (`ui/pages/deps.js`).
//!
//! The same functions as `indra deps list` and `indra deps audit` (src/deps),
//! with the answers as JSON:
//!
//! - `GET /api/deps/list?h=&target=` (Viewer): the inventory of a target.
//! - `POST /api/deps/audit` `{h, target, mode: "osv"|"advisories", advisories}`
//!   (Operator): known vulnerabilities. `osv` sends package names and
//!   versions to api.osv.dev; `advisories` reads OSV JSON from a file or
//!   folder inside the target and makes no network call. It writes no file,
//!   so `--read-only` does not refuse it.
//! - `GET /api/deps/audit?h=&target=` (Viewer): the last audit of that target
//!   (kept in memory, at most [`KEEP`] targets), and whether one is running.
//! - `POST /api/deps/save` `{h, target}` (Operator, not read-only): the last
//!   audit as `dependencies/.audit-<UTC date>.json` in the target, the raw
//!   audit file the `sh-dependency-audit` skill works from.
//!
//! Every audit answer carries the upgrade plan (`deps::upgrade_plan`).
//! Package names, versions, summaries and links come from files and the
//! network: the page renders them as text.

use crate::deck::api_util::{self, ApiError, ApiResult, App};
use crate::deck::users::Who;
use crate::deps::{self, AuditResult, Inventory, Source};
use axum::extract::{Query, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

/// How many targets' last audits are kept in memory.
pub const KEEP: usize = 16;

/// This page's routes, merged into the console's router behind its guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/deps/ping", get(ping))
        .route("/api/deps/list", get(list))
        .route("/api/deps/audit", get(audit_last).post(audit_run))
        .route("/api/deps/save", post(save))
}

/// `GET /api/deps/ping`: the page and its API are wired.
async fn ping(req: Request) -> Json<Value> {
    api_util::ping("deps", &req)
}

// ---- the inventory ---------------------------------------------------------------

fn inventory_json(inv: &Inventory) -> Value {
    let by_manifest: BTreeMap<&str, usize> = inv
        .manifests
        .iter()
        .map(|m| (m.path.as_str(), m.packages))
        .collect();
    let count = |f: &dyn Fn(&deps::Package) -> bool| inv.packages.iter().filter(|p| f(p)).count();
    json!({
        "manifests": inv.manifests,
        "packages": inv.packages,
        "counts": inv.counts,
        "by_manifest": by_manifest,
        "total": inv.packages.len(),
        "unpinned": inv.unpinned,
        "direct": count(&|p| p.direct == Some(true)),
        "transitive": count(&|p| p.direct == Some(false)),
        "dev": count(&|p| p.dev == Some(true)),
        // What an online audit would send: distinct pinned name and version pairs.
        "queryable": deps::queryable(&inv.packages).len(),
        "notes": inv.notes,
        "kinds": deps::FILE_KINDS,
    })
}

/// `GET /api/deps/list?h=&target=`: what `indra deps list <target> --json` finds.
async fn list(
    State(app): State<Arc<App>>,
    Query(q): Query<api_util::TargetQ>,
) -> ApiResult<Json<Value>> {
    let dir = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    api_util::blocking(move || {
        let inv = deps::scan(&dir).map_err(api_util::internal)?;
        let mut v = inventory_json(&inv);
        v["dir"] = json!(dir.display().to_string());
        Ok(Json(v))
    })
    .await
}

// ---- the last audit per target, in memory ----------------------------------------

#[derive(Clone)]
struct Stored {
    ran_at: u64,
    mode: String,
    advisories: Option<String>,
    by: String,
    took_ms: u64,
    /// Package name and version pairs sent to api.osv.dev (0 offline).
    sent: usize,
    result: AuditResult,
}

#[derive(Clone)]
struct Running {
    started: u64,
    mode: String,
    by: String,
}

#[derive(Default)]
struct Memory {
    done: HashMap<PathBuf, Stored>,
    running: HashMap<PathBuf, Running>,
}

fn memory() -> MutexGuard<'static, Memory> {
    static M: OnceLock<Mutex<Memory>> = OnceLock::new();
    M.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Keep `s` for `key`, dropping the oldest results beyond `cap` targets.
fn remember(m: &mut HashMap<PathBuf, Stored>, key: PathBuf, s: Stored, cap: usize) {
    m.insert(key, s);
    while m.len() > cap {
        let Some(oldest) = m
            .iter()
            .min_by_key(|(_, v)| v.ran_at)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        m.remove(&oldest);
    }
}

/// Marks a target's audit as running until it is dropped (also on a panic,
/// and also when the browser went away: the work and this mark live in the
/// blocking task, so the result is still kept).
struct RunMark(PathBuf);

impl RunMark {
    fn start(dir: &Path, mode: &str, by: &str) -> ApiResult<RunMark> {
        let mut m = memory();
        if let Some(r) = m.running.get(dir) {
            return Err(api_util::conflict(format!(
                "an audit of this target is already running (started by {})",
                r.by
            )));
        }
        m.running.insert(
            dir.to_path_buf(),
            Running {
                started: crate::deck::runs::now(),
                mode: mode.to_string(),
                by: by.to_string(),
            },
        );
        Ok(RunMark(dir.to_path_buf()))
    }
}

impl Drop for RunMark {
    fn drop(&mut self) {
        memory().running.remove(&self.0);
    }
}

fn running_json(r: Option<&Running>) -> Value {
    match r {
        Some(r) => json!({"started": r.started, "mode": r.mode, "by": r.by}),
        None => Value::Null,
    }
}

/// The answer about a target's last audit. A struct (not `json!`) so that
/// `result` keeps the field order of `indra deps audit --json`, and the page's
/// JSON download is that same file.
#[derive(Serialize)]
struct AuditAnswer<'a> {
    ran: bool,
    dir: String,
    now: u64,
    ran_at: u64,
    mode: &'a str,
    advisories: &'a Option<String>,
    by: &'a str,
    took_ms: u64,
    sent: usize,
    capped: bool,
    result: &'a AuditResult,
    plan: Vec<deps::Upgrade>,
    running: Value,
}

fn audit_json(dir: &Path, s: &Stored, running: Option<&Running>) -> Response {
    Json(AuditAnswer {
        ran: true,
        dir: dir.display().to_string(),
        now: crate::deck::runs::now(),
        ran_at: s.ran_at,
        mode: &s.mode,
        advisories: &s.advisories,
        by: &s.by,
        took_ms: s.took_ms,
        sent: s.sent,
        capped: deps::capped(&s.result),
        result: &s.result,
        plan: deps::upgrade_plan(&s.result),
        running: running_json(running),
    })
    .into_response()
}

// ---- running an audit ------------------------------------------------------------

#[derive(Deserialize)]
struct AuditReq {
    h: Option<String>,
    #[serde(default)]
    target: usize,
    mode: String,
    /// `advisories` mode: a file or folder of OSV JSON, relative to the target.
    #[serde(default)]
    advisories: String,
}

/// Where the advisories come from, checked before anything runs.
fn source_for(dir: &Path, mode: &str, rel: &str) -> ApiResult<(Source, Option<String>)> {
    match mode {
        "osv" => Ok((Source::Osv, None)),
        "advisories" => {
            let rel = rel.trim();
            if rel.is_empty() {
                return Err(api_util::bad(
                    "name the file or folder of OSV advisories, relative to the target",
                ));
            }
            let p = api_util::confined(dir, rel, &[])?;
            if p == dir {
                return Err(api_util::bad(
                    "name a file or folder inside the target, not the target itself",
                ));
            }
            Ok((
                Source::Advisories(p),
                Some(rel.replace('\\', "/").trim_matches('/').to_string()),
            ))
        }
        _ => Err(api_util::bad("mode is \"osv\" or \"advisories\"")),
    }
}

/// `POST /api/deps/audit`: run `indra deps audit` on a target and keep the result.
async fn audit_run(
    State(app): State<Arc<App>>,
    who: Option<Extension<Who>>,
    Json(b): Json<AuditReq>,
) -> ApiResult<Response> {
    let dir = api_util::target_dir(&app, b.h.as_deref(), b.target)?;
    let (source, rel) = source_for(&dir, &b.mode, &b.advisories)?;
    let by = who
        .map(|Extension(w)| w.user)
        .unwrap_or_else(|| "token".into());
    let mark = RunMark::start(&dir, &b.mode, &by)?;
    let mode = b.mode.clone();
    let key = dir.clone();
    let stored = api_util::blocking(move || {
        let _mark = mark;
        let t0 = std::time::Instant::now();
        let ran_at = crate::deck::runs::now();
        let inv = deps::scan(&dir).map_err(api_util::internal)?;
        let online = matches!(source, Source::Osv);
        let sent = if online {
            deps::queryable(&inv.packages).len()
        } else {
            0
        };
        let mut result = deps::audit_scanned(&inv, &dir, &source).map_err(|e| {
            if online {
                ApiError(
                    StatusCode::BAD_GATEWAY,
                    e.replace(
                        "use --advisories PATH for an offline audit",
                        "audit offline with a folder of OSV advisories inside the target",
                    ),
                )
            } else {
                api_util::bad(e)
            }
        })?;
        if let Some(r) = &rel {
            result.source = format!("advisories:{}", r);
        }
        let s = Stored {
            ran_at,
            mode,
            advisories: rel,
            by,
            took_ms: t0.elapsed().as_millis() as u64,
            sent,
            result,
        };
        remember(&mut memory().done, dir, s.clone(), KEEP);
        Ok(s)
    })
    .await?;
    Ok(audit_json(&key, &stored, None))
}

/// `GET /api/deps/audit?h=&target=`: the last audit of the target, if any.
async fn audit_last(
    State(app): State<Arc<App>>,
    Query(q): Query<api_util::TargetQ>,
) -> ApiResult<Response> {
    let dir = api_util::target_dir(&app, q.h.as_deref(), q.target)?;
    let m = memory();
    let running = m.running.get(&dir);
    Ok(match m.done.get(&dir) {
        Some(s) => audit_json(&dir, s, running),
        None => Json(json!({"ran": false, "running": running_json(running)})).into_response(),
    })
}

// ---- saving into the target ------------------------------------------------------

#[derive(Deserialize)]
struct SaveReq {
    h: Option<String>,
    #[serde(default)]
    target: usize,
}

/// The UTC date (`yyyy-mm-dd`) of a Unix time.
fn utc_date(ts: u64) -> String {
    crate::mem::time::format_unix(ts).chars().take(10).collect()
}

/// `POST /api/deps/save`: the last audit, as `indra deps audit --json` writes
/// it, to `dependencies/.audit-<date>.json` (the skill's raw audit file).
async fn save(State(app): State<Arc<App>>, Json(b): Json<SaveReq>) -> ApiResult<Json<Value>> {
    api_util::writable(&app)?;
    let dir = api_util::target_dir(&app, b.h.as_deref(), b.target)?;
    let s = memory().done.get(&dir).cloned().ok_or_else(|| {
        api_util::not_found("there is no audit of this target yet: run one first")
    })?;
    api_util::blocking(move || {
        let rel = format!("dependencies/.audit-{}.json", utc_date(s.ran_at));
        let p = api_util::confined_new(&dir, &rel, &["dependencies"])?;
        let replaced = p.exists();
        let text = serde_json::to_string_pretty(&s.result)
            .map_err(|e| api_util::internal(e.to_string()))?
            + "\n";
        std::fs::write(&p, &text).map_err(|e| api_util::internal(format!("{}: {}", rel, e)))?;
        Ok(Json(
            json!({"path": rel, "replaced": replaced, "bytes": text.len()}),
        ))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deck::config::{Harness, Settings};
    use axum::body::Body;
    use axum::http::{header, HeaderMap};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const AUTH: (&str, &str) = ("authorization", "Bearer 0123456789abcdef0123456789abcdef");

    /// A console whose harness has two targets: `target` with small
    /// manifests and an advisories folder, and `empty` with none.
    fn fixture(name: &str, read_only: bool) -> (Arc<App>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("indra-deps-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        let w = |rel: &str, s: &str| {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        w(
            "target/app/requirements.txt",
            "flask==1.0\njinja2==2.10\nrequests>=2\n",
        );
        w(
            "target/web/package-lock.json",
            r#"{"name":"web","lockfileVersion":3,"packages":{
                "":{"name":"web","dependencies":{"lodash":"^4"},"devDependencies":{"minimist":"^1"}},
                "node_modules/lodash":{"version":"4.17.11"},
                "node_modules/minimist":{"version":"1.2.0","dev":true}}}"#,
        );
        w(
            "target/Cargo.lock",
            "version = 3\n\n[[package]]\nname = \"smallvec\"\nversion = \"1.6.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        );
        w(
            "target/advisories-db/jinja2.json",
            r#"{"id":"GHSA-jjjj-0001","aliases":["CVE-2019-10906"],"summary":"Sandbox escape","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
               "affected":[{"package":{"ecosystem":"PyPI","name":"Jinja2"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.10.1"}]}]}],
               "references":[{"type":"ADVISORY","url":"https://example.org/a"}]}"#,
        );
        w(
            "target/advisories-db/jinja2-b.json",
            r#"{"id":"GHSA-jjjj-0002","summary":"Another","database_specific":{"severity":"MODERATE"},
               "affected":[{"package":{"ecosystem":"PyPI","name":"jinja2"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.11.3"}]}]}]}"#,
        );
        w(
            "target/advisories-db/lodash.json",
            r#"[{"id":"GHSA-llll-0001","summary":"Prototype pollution","database_specific":{"severity":"CRITICAL"},
               "affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.12"}]}]}]}]"#,
        );
        w("empty/README.md", "nothing here\n");
        w("outside/adv.json", r#"{"id":"X-1","affected":[]}"#);
        let target = std::fs::canonicalize(dir.join("target")).unwrap();
        let empty = std::fs::canonicalize(dir.join("empty")).unwrap();
        let h = Harness {
            name: "t".into(),
            description: String::new(),
            root: std::fs::canonicalize(&dir).unwrap(),
            agents: vec![],
            skills: vec![],
            prompts: vec![],
            memory: vec![],
            targets: vec![target, empty],
            runs: None,
            findings: vec![],
            group_by: None,
            stages: vec![],
            builtin: false,
        };
        let settings = Settings {
            harnesses: vec![h],
            runners: vec![],
            presets: vec![],
            profiles: vec![],
            connectors: vec![],
            components: vec![],
            bind: "127.0.0.1:0".into(),
            read_only,
            config_path: None,
            data_dir: dir.join("data"),
            local_max_parallel: 4,
            webrtc: false,
            ice_servers: vec![],
            nodes: vec![],
            workflows: vec![],
            teams: vec![],
            marketplaces: vec![],
            terminal: Default::default(),
            accounts: vec![],
            routing: Default::default(),
            tools: vec![],
            siem: vec![],
            shell_steps: true,
            workflow_errors: vec![],
            repo_dirs: vec![],
            approvals: Default::default(),
            prices: vec![],
        };
        (App::new(settings, TOKEN.into(), true), dir)
    }

    async fn call(
        app: &Arc<App>,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, String) {
        let mut b = axum::http::Request::builder().method(method).uri(uri);
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            b = b.header("host", "127.0.0.1:7878");
        }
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
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    async fn ok(app: &Arc<App>, method: &str, uri: &str, body: Option<Value>) -> Value {
        let (s, _, b) = call(app, method, uri, &[AUTH], body).await;
        assert_eq!(s, StatusCode::OK, "{} {}: {}", method, uri, b);
        serde_json::from_str(&b).unwrap()
    }

    async fn status(app: &Arc<App>, method: &str, uri: &str, body: Option<Value>) -> StatusCode {
        call(app, method, uri, &[AUTH], body).await.0
    }

    fn offline(target: usize, rel: &str) -> Option<Value> {
        Some(json!({"h": "t", "target": target, "mode": "advisories", "advisories": rel}))
    }

    #[tokio::test]
    async fn inventory_counts_and_the_empty_target() {
        let (app, dir) = fixture("list", false);
        let v = ok(&app, "GET", "/api/deps/list?h=t&target=0", None).await;
        assert_eq!(v["total"], 6);
        assert_eq!(v["counts"]["PyPI"], 3);
        assert_eq!(v["counts"]["npm"], 2);
        assert_eq!(v["counts"]["crates.io"], 1);
        assert_eq!(v["by_manifest"]["app/requirements.txt"], 3);
        assert_eq!(v["by_manifest"]["web/package-lock.json"], 2);
        assert_eq!(v["by_manifest"]["Cargo.lock"], 1);
        assert_eq!(v["unpinned"], 1);
        assert_eq!(v["queryable"], 5);
        assert_eq!(v["dev"], 1);
        assert_eq!(v["kinds"].as_array().unwrap().len(), 14);
        let p = v["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "minimist")
            .unwrap();
        assert_eq!(
            (&p["ecosystem"], &p["version"], &p["dev"], &p["manifest"]),
            (
                &json!("npm"),
                &json!("1.2.0"),
                &json!(true),
                &json!("web/package-lock.json")
            )
        );
        let e = ok(&app, "GET", "/api/deps/list?h=t&target=1", None).await;
        assert_eq!(e["total"], 0);
        assert!(e["manifests"].as_array().unwrap().is_empty());
        assert_eq!(
            status(&app, "GET", "/api/deps/list?h=t&target=9", None).await,
            StatusCode::BAD_REQUEST
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn offline_audit_is_remembered_planned_and_saved() {
        let (app, dir) = fixture("audit", false);
        // Nothing yet.
        let v = ok(&app, "GET", "/api/deps/audit?h=t&target=0", None).await;
        assert_eq!(v["ran"], false);
        assert!(v["running"].is_null());
        assert_eq!(
            status(
                &app,
                "POST",
                "/api/deps/save",
                Some(json!({"h": "t", "target": 0}))
            )
            .await,
            StatusCode::NOT_FOUND
        );
        // The advisories folder, with a Windows separator too.
        let v = ok(
            &app,
            "POST",
            "/api/deps/audit",
            offline(0, "advisories-db\\"),
        )
        .await;
        assert_eq!(v["ran"], true);
        assert_eq!(
            (&v["mode"], &v["advisories"]),
            (&json!("advisories"), &json!("advisories-db"))
        );
        assert_eq!(v["sent"], 0);
        assert_eq!(v["capped"], false);
        assert_eq!(v["by"], "token");
        let r = &v["result"];
        assert_eq!(r["source"], "advisories:advisories-db");
        assert_eq!(r["packages"], 6);
        assert_eq!(r["unpinned"], 1);
        assert_eq!(r["vulnerable_packages"], 2);
        assert_eq!(r["counts"]["critical"], 1);
        assert_eq!(r["counts"]["high"], 1);
        assert_eq!(r["counts"]["medium"], 1);
        let ids: Vec<&str> = r["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec!["GHSA-llll-0001", "GHSA-jjjj-0001", "GHSA-jjjj-0002"]
        );
        let j = &r["vulnerabilities"][1];
        assert_eq!(j["aliases"], json!(["CVE-2019-10906"]));
        assert_eq!(j["cvss"]["score"], 7.5);
        assert_eq!(j["match"], "range");
        assert_eq!(j["url"], "https://example.org/a");
        // The plan: jinja2 2.10 -> 2.11.3 (clears both), lodash 4.17.11 -> 4.17.12.
        let plan = v["plan"].as_array().unwrap();
        assert_eq!(plan.len(), 2);
        let jp = plan.iter().find(|x| x["package"] == "jinja2").unwrap();
        assert_eq!(jp["to"], "2.11.3");
        assert_eq!(jp["step"], "minor");
        assert_eq!(jp["clears"].as_array().unwrap().len(), 2);
        assert_eq!(jp["clears_severity"], "high");
        let lp = plan.iter().find(|x| x["package"] == "lodash").unwrap();
        assert_eq!(
            (&lp["to"], &lp["step"]),
            (&json!("4.17.12"), &json!("patch"))
        );
        // The result keeps the CLI's field order, so the page's download is the same file.
        let (_, _, raw) = call(&app, "GET", "/api/deps/audit?h=t&target=0", &[AUTH], None).await;
        assert!(raw.contains("\"result\":{\"source\":"), "{}", raw);
        assert!(
            raw.contains(
                "\"summary\":\"Sandbox escape\",\"details\":\"\",\"symbols\":[],\"severity\""
            ),
            "{}",
            raw
        );
        // Remembered, for a reload or another user.
        let again = ok(&app, "GET", "/api/deps/audit?h=t&target=0", None).await;
        assert_eq!(again["result"], v["result"]);
        assert_eq!(again["plan"], v["plan"]);
        assert_eq!(again["ran_at"], v["ran_at"]);
        // The other target has its own (no) result.
        let other = ok(&app, "GET", "/api/deps/audit?h=t&target=1", None).await;
        assert_eq!(other["ran"], false);
        // Saved where the skill writes its raw audit, in the CLI's JSON shape.
        let s = ok(
            &app,
            "POST",
            "/api/deps/save",
            Some(json!({"h": "t", "target": 0})),
        )
        .await;
        let rel = s["path"].as_str().unwrap();
        assert!(
            rel.starts_with("dependencies/.audit-") && rel.ends_with(".json"),
            "{}",
            rel
        );
        assert_eq!(s["replaced"], false);
        let file = dir.join("target").join(rel);
        let saved: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(saved, v["result"]);
        let s = ok(
            &app,
            "POST",
            "/api/deps/save",
            Some(json!({"h": "t", "target": 0})),
        )
        .await;
        assert_eq!(s["replaced"], true);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn offline_audit_of_an_empty_target_and_bad_requests() {
        let (app, dir) = fixture("audit-bad", false);
        std::fs::create_dir_all(dir.join("empty/adv")).unwrap();
        std::fs::copy(
            dir.join("target/advisories-db/jinja2.json"),
            dir.join("empty/adv/a.json"),
        )
        .unwrap();
        let v = ok(&app, "POST", "/api/deps/audit", offline(1, "adv/a.json")).await;
        assert_eq!(v["result"]["packages"], 0);
        assert!(v["plan"].as_array().unwrap().is_empty());
        assert!(v["result"]["notes"][0]
            .as_str()
            .unwrap()
            .starts_with("no dependency files found"));
        // A missing folder, an empty path, the target itself, a bad mode,
        // and a file that holds no advisory.
        assert_eq!(
            status(&app, "POST", "/api/deps/audit", offline(0, "missing-db")).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(&app, "POST", "/api/deps/audit", offline(0, " ")).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(&app, "POST", "/api/deps/audit", offline(0, ".")).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(
                &app,
                "POST",
                "/api/deps/audit",
                Some(json!({"h": "t", "target": 0, "mode": "web"}))
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        let (s, _, b) = call(
            &app,
            "POST",
            "/api/deps/audit",
            &[AUTH],
            offline(0, "app/requirements.txt"),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(b.contains("no OSV advisories found"), "{}", b);
        // None of those left an audit behind or a running mark.
        let v = ok(&app, "GET", "/api/deps/audit?h=t&target=0", None).await;
        assert_eq!((&v["ran"], &v["running"]), (&json!(false), &Value::Null));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_advisories_path_stays_inside_the_target() {
        let (app, dir) = fixture("confine", false);
        for rel in [
            "../outside",
            "advisories-db/../../outside/adv.json",
            "/etc",
            "\\outside",
            "C:/Windows",
        ] {
            assert_eq!(
                status(&app, "POST", "/api/deps/audit", offline(0, rel)).await,
                StatusCode::FORBIDDEN,
                "{}",
                rel
            );
        }
        let abs = dir.join("outside").display().to_string();
        assert_eq!(
            status(&app, "POST", "/api/deps/audit", offline(0, &abs)).await,
            StatusCode::FORBIDDEN
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("outside"), dir.join("target/linked-db")).unwrap();
            assert_eq!(
                status(&app, "POST", "/api/deps/audit", offline(0, "linked-db")).await,
                StatusCode::FORBIDDEN
            );
            // Saving through a `dependencies` symlink that leaves the target is refused too.
            ok(&app, "POST", "/api/deps/audit", offline(0, "advisories-db")).await;
            std::os::unix::fs::symlink(dir.join("outside"), dir.join("target/dependencies"))
                .unwrap();
            assert_eq!(
                status(
                    &app,
                    "POST",
                    "/api/deps/save",
                    Some(json!({"h": "t", "target": 0}))
                )
                .await,
                StatusCode::FORBIDDEN
            );
            assert!(!dir.join("outside").read_dir().unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".audit-")));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn read_only_audits_but_does_not_save() {
        let (app, dir) = fixture("ro", true);
        let v = ok(&app, "POST", "/api/deps/audit", offline(0, "advisories-db")).await;
        assert_eq!(v["result"]["vulnerable_packages"], 2);
        let (s, _, b) = call(
            &app,
            "POST",
            "/api/deps/save",
            &[AUTH],
            Some(json!({"h": "t", "target": 0})),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(b.contains("read-only"), "{}", b);
        assert!(!dir.join("target/dependencies").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn token_only_and_a_viewer_reads_but_does_not_run_or_save() {
        let (app, dir) = fixture("roles", false);
        for uri in [
            "/api/deps/list?h=t",
            "/api/deps/audit?h=t",
            "/api/deps/ping",
        ] {
            assert_eq!(
                call(&app, "GET", uri, &[], None).await.0,
                StatusCode::UNAUTHORIZED,
                "{}",
                uri
            );
            assert_eq!(
                call(&app, "GET", uri, &[("authorization", "Bearer wrong")], None)
                    .await
                    .0,
                StatusCode::UNAUTHORIZED,
                "{}",
                uri
            );
            assert_eq!(
                call(&app, "GET", uri, &[AUTH, ("host", "evil.example")], None)
                    .await
                    .0,
                StatusCode::FORBIDDEN,
                "{}",
                uri
            );
        }
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/deps/audit",
                &[],
                offline(0, "advisories-db")
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        // A cross-site write is refused even with the token.
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/deps/audit",
                &[AUTH, ("origin", "http://evil.example")],
                offline(0, "advisories-db")
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // An operator runs one, so the viewer has something to read.
        ok(&app, "POST", "/api/deps/audit", offline(0, "advisories-db")).await;

        use crate::deck::users::Role;
        app.users.add("ada", Role::Admin, "ada-pass-12345").unwrap();
        app.users
            .add("vic", Role::Viewer, "vic-pass-12345")
            .unwrap();
        app.users
            .add("ops", Role::Operator, "ops-pass-12345")
            .unwrap();
        let login = |name: &'static str, pass: &'static str| {
            let app = app.clone();
            async move {
                let (st, h, b) = call(
                    &app,
                    "POST",
                    "/api/login",
                    &[],
                    Some(json!({ "name": name, "password": pass })),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{}", b);
                h[header::SET_COOKIE]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string()
            }
        };
        let vic = login("vic", "vic-pass-12345").await;
        let c = [("cookie", vic.as_str())];
        for uri in [
            "/api/deps/list?h=t&target=0",
            "/api/deps/audit?h=t&target=0",
        ] {
            let (s, _, b) = call(&app, "GET", uri, &c, None).await;
            assert_eq!(s, StatusCode::OK, "{}: {}", uri, b);
        }
        let (_, _, b) = call(&app, "GET", "/api/deps/audit?h=t&target=0", &c, None).await;
        let v: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["ran"], true);
        assert_eq!(v["plan"].as_array().unwrap().len(), 2);
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/deps/audit",
                &c,
                offline(0, "advisories-db")
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/deps/save",
                &c,
                Some(json!({"h": "t", "target": 0}))
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert!(!dir.join("target/dependencies").exists());
        // An operator may run and save; the audit names who ran it.
        let ops = login("ops", "ops-pass-12345").await;
        let c = [("cookie", ops.as_str())];
        let (s, _, b) = call(
            &app,
            "POST",
            "/api/deps/audit",
            &c,
            offline(0, "advisories-db"),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", b);
        assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["by"], "ops");
        let (s, _, b) = call(
            &app,
            "POST",
            "/api/deps/save",
            &c,
            Some(json!({"h": "t", "target": 0})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", b);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_audit_per_target_at_a_time() {
        let d = std::env::temp_dir().join(format!("indra-deps-mark-{}", std::process::id()));
        let m = RunMark::start(&d, "osv", "ada").unwrap();
        let e = RunMark::start(&d, "osv", "bob").err().unwrap();
        assert_eq!(e.0, StatusCode::CONFLICT);
        assert!(e.1.contains("ada"));
        assert_eq!(running_json(memory().running.get(&d))["by"], "ada");
        drop(m);
        assert!(!memory().running.contains_key(&d));
        let again = RunMark::start(&d, "advisories", "bob").unwrap();
        drop(again);
    }

    #[test]
    fn at_most_keep_targets_are_remembered_oldest_dropped() {
        let r: AuditResult = serde_json::from_value(json!({
            "source": "osv", "packages": 0, "checked": 0, "unpinned": 0, "vulnerable_packages": 0,
            "counts": {}, "vulnerabilities": [], "notes": []
        }))
        .unwrap();
        let s = |t: u64| Stored {
            ran_at: t,
            mode: "osv".into(),
            advisories: None,
            by: "x".into(),
            took_ms: 0,
            sent: 0,
            result: r.clone(),
        };
        let mut m = HashMap::new();
        for i in 0..(KEEP as u64 + 3) {
            remember(&mut m, PathBuf::from(format!("t{}", i)), s(100 + i), KEEP);
        }
        assert_eq!(m.len(), KEEP);
        assert!(!m.contains_key(&PathBuf::from("t0")));
        assert!(!m.contains_key(&PathBuf::from("t2")));
        assert!(m.contains_key(&PathBuf::from("t3")));
        // Running again for a kept target replaces it, not adds.
        remember(&mut m, PathBuf::from("t3"), s(999), KEEP);
        assert_eq!(m.len(), KEEP);
        assert_eq!(m[&PathBuf::from("t3")].ran_at, 999);
    }

    #[test]
    fn dates_are_utc() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(1_765_670_399), "2025-12-13");
        assert_eq!(utc_date(1_765_670_400), "2025-12-14");
    }
}
