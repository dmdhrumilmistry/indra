//! `/api/soc/*`: the API of the SOC page (`ui/pages/soc.js`).
//!
//! Roles (`users::needed`): Operator, even to read: its answers hold log data.
//!
//! Every endpoint calls the same functions as the command line (`indra siem
//! summary|compare|silent|timeline|search`, `indra ioc extract|sweep|email`)
//! and gets their data back instead of printed text. Read-only towards the
//! data sources: the only way out is `siem::search`, run on the blocking pool.
//! Text from logs, e-mails and indicators is untrusted: what the page shows
//! as a cell has terminal control sequences removed (`siem::one_line`), links
//! from an e-mail are defanged, and the JSON a page offers as a download keeps
//! the original values, as `--json` does.
//!
//! Endpoints (query `source=` names a data source from `indra siem list`):
//! - `GET  /api/soc/summary?source&since&until&min_level`
//! - `GET  /api/soc/compare?source&since&baseline&min_level`
//! - `GET  /api/soc/silent?source&since&baseline`
//! - `GET  /api/soc/timeline?source&query&host&since&until&around&window&limit`
//! - `GET  /api/soc/search?source&query&since&until&min_level&limit`
//! - `POST /api/soc/ioc/extract {text, types, public_only}`
//! - `POST /api/soc/ioc/export {text, types, public_only, format, defang}`
//! - `POST /api/soc/ioc/sweep {source, text, since, until, types, limit_per}`
//! - `POST /api/soc/email {name, text | base64}` (at most [`MAX_EMAIL`] bytes)
//! - `POST /api/soc/email/save?h&target= {name, text | base64}`: writes the
//!   message to `phishing/inbox/` of the target (refused read-only), for the
//!   `sh-phishing-triage` agent.

use crate::deck::api_util::{self, bad, forbidden, not_found, ApiError, ApiResult, App};
use crate::deck::email;
use crate::deck::ioc::{self, Kind};
use crate::deck::siem::{self, one_line, Source};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// The largest e-mail the page may send for analysis or saving (10 MB).
pub const MAX_EMAIL: usize = 10 * 1024 * 1024;
/// The search limit of a summary: the most a source returns.
const SUMMARY_LIMIT: usize = 2000;
/// The most rows a timeline may ask for (as on the command line).
const TIMELINE_MAX: usize = 2000;

/// This page's routes, merged into the console's router behind its guard.
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/soc/ping", get(ping))
        .route("/api/soc/summary", get(summary))
        .route("/api/soc/compare", get(compare))
        .route("/api/soc/silent", get(silent))
        .route("/api/soc/timeline", get(timeline))
        .route("/api/soc/search", get(search))
        .route(
            "/api/soc/ioc/extract",
            post(ioc_extract).layer(DefaultBodyLimit::max(8 << 20)),
        )
        .route(
            "/api/soc/ioc/export",
            post(ioc_export).layer(DefaultBodyLimit::max(8 << 20)),
        )
        .route(
            "/api/soc/ioc/sweep",
            post(ioc_sweep).layer(DefaultBodyLimit::max(8 << 20)),
        )
        // Base64 of 10 MB is 13.4 MB, plus the JSON around it.
        .route(
            "/api/soc/email",
            post(email_analyze).layer(DefaultBodyLimit::max(16 << 20)),
        )
        .route(
            "/api/soc/email/save",
            post(email_save).layer(DefaultBodyLimit::max(16 << 20)),
        )
}

/// `GET /api/soc/ping`: the page and its API are wired.
async fn ping(req: Request) -> Json<Value> {
    api_util::ping("soc", &req)
}

// ---- helpers ---------------------------------------------------------------------

/// 502: the data source failed (unreachable, refused, not JSON, ...).
fn source_failed(msg: String) -> ApiError {
    ApiError(StatusCode::BAD_GATEWAY, msg)
}

/// A configured, enabled data source with its secrets resolved.
fn open_source(app: &App, name: &str) -> ApiResult<Source> {
    let s = app.settings();
    let name = name.trim();
    if name.is_empty() {
        return Err(bad("choose a data source (source=)"));
    }
    if !s.siem.iter().any(|c| c.name == name) {
        return Err(not_found(format!(
            "no data source named '{}'. Data sources are [[tool]] entries of kind {} (Settings > MCP & tools)",
            name,
            siem::KINDS.join(", ")
        )));
    }
    if s.tools.iter().any(|t| t.name == name && t.disabled) {
        return Err(bad(format!("the data source '{}' is turned off", name)));
    }
    siem::source(&s, name).map_err(bad)
}

/// Run a search (or several) on the blocking pool: a log-file source reads
/// files synchronously, and a long sweep must not hold a runtime thread.
async fn on_pool<T, F>(f: F) -> ApiResult<T>
where
    F: std::future::Future<Output = Result<T, String>> + Send + 'static,
    T: Send + 'static,
{
    let rt = tokio::runtime::Handle::current();
    api_util::blocking(move || rt.block_on(f).map_err(source_failed)).await
}

/// The query string every read endpoint takes; turned into the JSON
/// arguments the CLI and MCP functions read.
#[derive(Debug, Default, Deserialize)]
struct WinQ {
    #[serde(default)]
    source: String,
    since: Option<String>,
    until: Option<String>,
    baseline: Option<String>,
    min_level: Option<u64>,
    query: Option<String>,
    /// Comma-separated host names.
    host: Option<String>,
    around: Option<String>,
    window: Option<String>,
    limit: Option<u64>,
}

impl WinQ {
    fn args(&self) -> Value {
        let mut a = json!({});
        let mut put = |k: &str, v: &Option<String>| {
            if let Some(v) = v.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                a[k] = json!(v);
            }
        };
        put("since", &self.since);
        put("until", &self.until);
        put("baseline", &self.baseline);
        put("query", &self.query);
        put("around", &self.around);
        put("window", &self.window);
        if let Some(h) = &self.host {
            let hosts: Vec<&str> = h
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect();
            if !hosts.is_empty() {
                a["host"] = json!(hosts);
            }
        }
        if let Some(l) = self.min_level {
            a["min_level"] = json!(l);
        }
        if let Some(l) = self.limit {
            a["limit"] = json!(l);
        }
        a
    }
}

/// Notes the CLI prints as lines, as a list.
fn lines(s: &str) -> Vec<String> {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

fn clean_all(v: &[String]) -> Vec<String> {
    v.iter().map(|s| one_line(s)).collect()
}

/// Log text for a `<pre>`: a JSON record pretty-printed (control characters
/// come out escaped), anything else line by line through `one_line`.
fn raw_view(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) if v.is_object() || v.is_array() => {
            serde_json::to_string_pretty(&v).unwrap_or_else(|_| one_line(raw))
        }
        _ => raw.lines().map(one_line).collect::<Vec<_>>().join("\n"),
    }
}

fn iso_ms(ms: u64) -> Option<String> {
    (ms > 0).then(|| crate::mem::time::format_unix(ms / 1000))
}

// ---- summary, compare, silent ----------------------------------------------------

/// `GET /api/soc/summary`: `indra siem summary` as JSON: totals, by rule (noisy
/// flagged), by host, by technique, by level and per hour.
async fn summary(State(app): State<Arc<App>>, Query(q): Query<WinQ>) -> ApiResult<Json<Value>> {
    let src = open_source(&app, &q.source)?;
    let mut a = q.args();
    a["limit"] = json!(SUMMARY_LIMIT);
    let query = siem::summary_query_of(&a).map_err(bad)?;
    let (name, kind) = (src.cfg.name.clone(), src.cfg.kind.clone());
    let qq = query.clone();
    let events = on_pool(async move { siem::search(&src, &qq).await }).await?;
    let mut s = siem::summarize(&events, query.limit, query.from, query.to);
    for r in &mut s.by_rule {
        r.rule = one_line(&r.rule);
        r.techniques = clean_all(&r.techniques);
    }
    for h in &mut s.by_host {
        h.host = one_line(&h.host);
    }
    for t in &mut s.by_technique {
        t.technique = one_line(&t.technique);
    }
    s.noisy = clean_all(&s.noisy);
    let mut notes = Vec::new();
    if s.limit_reached {
        notes.push(format!(
            "The limit of {} events was reached: these are the newest, older events in the window are not counted.",
            s.limit
        ));
    }
    if s.no_time > 0 {
        notes.push(format!(
            "{} event(s) had no time and are not in the per-hour counts.",
            s.no_time
        ));
    }
    Ok(Json(json!({
        "source": name, "kind": kind, "noisy_percent": siem::NOISY_PERCENT,
        "summary": s, "notes": notes,
    })))
}

/// `GET /api/soc/compare`: `indra siem compare`: the last `since` (24h) against
/// the `baseline` (7d) right before it.
async fn compare(State(app): State<Arc<App>>, Query(q): Query<WinQ>) -> ApiResult<Json<Value>> {
    let src = open_source(&app, &q.source)?;
    let a = q.args();
    siem::windows_of(&a, crate::deck::engage::now()).map_err(bad)?;
    let name = src.cfg.name.clone();
    let (mut c, limit) = on_pool(async move { siem::compare_of(&src, &a).await }).await?;
    let notes = lines(&siem::limit_notes(&c.current, &c.baseline, limit, false));
    for r in &mut c.new_rules {
        r.rule = one_line(&r.rule);
        r.techniques = clean_all(&r.techniques);
    }
    for h in &mut c.new_hosts {
        h.host = one_line(&h.host);
    }
    for s in &mut c.spikes {
        s.rule = one_line(&s.rule);
    }
    for g in &mut c.gone_rules {
        g.rule = one_line(&g.rule);
    }
    Ok(Json(json!({
        "source": name, "limit": limit, "compare": c, "notes": notes,
        "spike_factor": siem::SPIKE_FACTOR, "spike_min_events": siem::SPIKE_MIN_EVENTS,
    })))
}

/// `GET /api/soc/silent`: `indra siem silent`: hosts seen in the baseline and
/// silent now.
async fn silent(State(app): State<Arc<App>>, Query(q): Query<WinQ>) -> ApiResult<Json<Value>> {
    let src = open_source(&app, &q.source)?;
    let a = q.args();
    siem::windows_of(&a, crate::deck::engage::now()).map_err(bad)?;
    let name = src.cfg.name.clone();
    let (mut r, limit) = on_pool(async move { siem::silent_of(&src, &a).await }).await?;
    let notes = lines(&siem::limit_notes(&r.current, &r.baseline, limit, true));
    for h in &mut r.silent {
        h.host = one_line(&h.host);
    }
    Ok(Json(
        json!({ "source": name, "limit": limit, "silent": r, "notes": notes }),
    ))
}

// ---- timeline and search ---------------------------------------------------------

/// `GET /api/soc/timeline`: `indra siem timeline`: events oldest first, gaps of
/// over an hour marked. `timeline` is the CLI's `--format json` (original
/// text), `rows` the same for the screen (control sequences removed, gaps in
/// words) and `markdown` its `--format md`.
async fn timeline(State(app): State<Arc<App>>, Query(q): Query<WinQ>) -> ApiResult<Json<Value>> {
    let src = open_source(&app, &q.source)?;
    let spec =
        siem::timeline_spec_of(&q.args(), crate::deck::engage::now(), TIMELINE_MAX).map_err(bad)?;
    let note = siem::files_note(&src.cfg, &spec.query.text);
    let (name, kind) = (src.cfg.name.clone(), src.cfg.kind.clone());
    let query = spec.query.clone();
    let events = on_pool(async move { siem::search(&src, &query).await }).await?;
    let t = siem::build_timeline(&events, &spec);
    let rows: Vec<Value> = t
        .events
        .iter()
        .map(|r| {
            json!({
                "time": r.time, "ts": r.ts, "host": one_line(&r.host), "level": r.level,
                "what": one_line(&r.what), "techniques": clean_all(&r.techniques),
                "gap_before_secs": r.gap_before_secs,
                "gap": r.gap_before_secs.map(siem::human_span),
            })
        })
        .collect();
    Ok(Json(json!({
        "source": name, "kind": kind, "note": note,
        "notes": lines(&siem::timeline_notes(&t)),
        "markdown": siem::render_timeline_md(&name, &t),
        "rows": rows, "timeline": t, "gap_secs": siem::GAP_SECS,
    })))
}

/// `GET /api/soc/search`: `indra siem search`: the newest events that match
/// (default 50, at most 500), each with its raw record.
async fn search(State(app): State<Arc<App>>, Query(q): Query<WinQ>) -> ApiResult<Json<Value>> {
    let src = open_source(&app, &q.source)?;
    let query = siem::query_of(&q.args(), false).map_err(bad)?;
    let note = siem::files_note(&src.cfg, &query.text);
    let (name, kind) = (src.cfg.name.clone(), src.cfg.kind.clone());
    let qq = query.clone();
    let events = on_pool(async move { siem::search(&src, &qq).await }).await?;
    let limit_reached = events.len() >= query.limit;
    let rows: Vec<Value> = events
        .iter()
        .map(|e| {
            json!({
                "ts": e.ts, "time": iso_ms(e.ts), "host": one_line(&e.host),
                "rule": one_line(&e.rule), "level": e.level, "mitre": clean_all(&e.mitre),
                "message": one_line(&e.message), "raw": raw_view(&e.raw),
            })
        })
        .collect();
    let mut notes = Vec::new();
    if limit_reached {
        notes.push(format!(
            "The limit of {} events was reached: these are the newest, older matches in the window are not shown, so counts are lower bounds.",
            query.limit
        ));
    }
    Ok(Json(json!({
        "source": name, "kind": kind, "note": note, "notes": notes,
        "query": query.text, "from": query.from, "to": query.to,
        "limit": query.limit, "limit_reached": limit_reached, "events": rows,
    })))
}

// ---- indicators --------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct IocBody {
    #[serde(default)]
    text: String,
    /// Kinds to keep (`ip`, `url`, ...); empty: all.
    #[serde(default)]
    types: Vec<String>,
    #[serde(default)]
    public_only: bool,
    /// export: `csv`, `json` or `stix`.
    #[serde(default)]
    format: String,
    #[serde(default)]
    defang: bool,
    // sweep
    #[serde(default)]
    source: String,
    since: Option<String>,
    until: Option<String>,
    limit_per: Option<usize>,
}

fn checked_text(b: &IocBody) -> ApiResult<()> {
    if b.text.len() > ioc::MAX_TEXT {
        return Err(api_util::too_large(format!(
            "the text is {} bytes; the most read here is {}",
            b.text.len(),
            ioc::MAX_TEXT
        )));
    }
    Ok(())
}

/// The indicators in `b.text`, with the `ioc extract` filters applied.
fn indicators_of(b: &IocBody) -> ApiResult<Vec<ioc::Indicator>> {
    checked_text(b)?;
    let kinds = ioc::parse_types(&b.types).map_err(bad)?;
    let mut v = ioc::extract(&b.text);
    ioc::only_types(&mut v, &kinds);
    if b.public_only {
        ioc::public_only(&mut v);
    }
    Ok(v)
}

/// `POST /api/soc/ioc/extract`: `indra ioc extract` on the text sent, each
/// value also defanged. A pure function of the body: no source is touched.
async fn ioc_extract(Json(b): Json<IocBody>) -> ApiResult<Json<Value>> {
    let v = api_util::blocking(move || indicators_of(&b)).await?;
    let rows: Vec<Value> = v
        .iter()
        .map(|i| {
            json!({ "type": i.kind.as_str(), "value": i.value, "defanged": ioc::defang(i.kind, &i.value),
                    "count": i.count, "note": i.note })
        })
        .collect();
    Ok(Json(json!({ "count": rows.len(), "indicators": rows })))
}

/// `POST /api/soc/ioc/export`: the CSV, JSON or STIX 2.1 text `indra ioc
/// extract --format ...` prints, for a download.
async fn ioc_export(Json(b): Json<IocBody>) -> ApiResult<Json<Value>> {
    api_util::blocking(move || {
        let v = indicators_of(&b)?;
        let (file, kind, body) = match b.format.as_str() {
            "csv" => (
                "indicators.csv",
                "text/csv",
                ioc::render_extract(&v, false, true, b.defang),
            ),
            "json" => (
                "indicators.json",
                "application/json",
                ioc::render_extract(&v, true, false, b.defang),
            ),
            "stix" => {
                if b.defang {
                    return Err(bad(
                        "defanged values do not apply to STIX (STIX holds the real values)",
                    ));
                }
                (
                    "indicators.stix.json",
                    "application/json",
                    ioc::render_stix(&v, crate::deck::engage::now()).map_err(api_util::internal)?,
                )
            }
            _ => return Err(bad("format is one of csv, json, stix")),
        };
        Ok(Json(
            json!({ "file": file, "content_type": kind, "count": v.len(), "body": body }),
        ))
    })
    .await
}

/// `POST /api/soc/ioc/sweep`: `indra ioc sweep`: one read-only search per
/// indicator in the text (at most 200).
async fn ioc_sweep(State(app): State<Arc<App>>, Json(b): Json<IocBody>) -> ApiResult<Json<Value>> {
    checked_text(&b)?;
    let src = open_source(&app, &b.source)?;
    let kinds = ioc::parse_types(&b.types).map_err(bad)?;
    let now = crate::deck::engage::now();
    let from = siem::parse_time(b.since.as_deref().unwrap_or("7d"), now).map_err(bad)?;
    let to = match b.until.as_deref().filter(|u| !u.trim().is_empty()) {
        Some(u) => siem::parse_time(u, now).map_err(bad)?,
        None => now,
    };
    if to <= from {
        return Err(bad("until must be after since"));
    }
    if ioc::prepare(&b.text, &kinds).0.is_empty() {
        return Err(bad("no indicators found in the text"));
    }
    let limit_per = b.limit_per.unwrap_or(100);
    let text = b.text;
    let r = on_pool(async move { ioc::sweep_text(&src, &text, &kinds, from, to, limit_per).await })
        .await?;
    let row = |h: &ioc::SweepHit| {
        let k = Kind::parse(&h.kind).unwrap_or(Kind::Hash);
        json!({
            "type": h.kind, "value": h.value, "defanged": ioc::defang(k, &h.value),
            "hits": h.hits, "at_limit": h.at_limit, "first_seen": h.first_seen,
            "last_seen": h.last_seen, "hosts": clean_all(&h.hosts),
        })
    };
    let mut notes = Vec::new();
    if r.left_out > 0 {
        notes.push(format!(
            "{} more indicator(s) were left out: at most {} are searched.",
            r.left_out,
            ioc::MAX_SWEEP
        ));
    }
    if r.hits.iter().any(|h| h.at_limit) {
        notes.push(format!(
            "N+ means {} or more: the search stopped at its limit, so first and last seen are of the newest events.",
            r.limit_per
        ));
    }
    Ok(Json(json!({
        "source": r.source, "from": r.from, "to": r.to, "limit_per": r.limit_per,
        "searched": r.searched, "left_out": r.left_out, "notes": notes,
        "hits": r.hits.iter().map(row).collect::<Vec<_>>(),
        "no_hits": r.no_hits.iter().map(row).collect::<Vec<_>>(),
    })))
}

// ---- e-mail ------------------------------------------------------------------------

/// A message the browser sent: its file name, and its bytes as text or base64.
#[derive(Debug, Default, Deserialize)]
struct EmailBody {
    #[serde(default)]
    name: String,
    text: Option<String>,
    base64: Option<String>,
}

fn too_big(n: usize) -> ApiError {
    api_util::too_large(format!(
        "the message is {} bytes; the most accepted is {} (10 MB)",
        n, MAX_EMAIL
    ))
}

/// The message's bytes, at most [`MAX_EMAIL`], or a refusal.
fn email_bytes(b: &EmailBody) -> ApiResult<Vec<u8>> {
    match (&b.text, &b.base64) {
        (Some(t), None) => {
            if t.len() > MAX_EMAIL {
                return Err(too_big(t.len()));
            }
            Ok(t.as_bytes().to_vec())
        }
        (None, Some(s)) => {
            // Four characters carry three bytes; anything far above is refused unread.
            if s.len() / 4 * 3 > MAX_EMAIL + 3 {
                return Err(too_big(s.len() / 4 * 3));
            }
            let (bytes, cut) = email::base64_decode(s.as_bytes(), MAX_EMAIL);
            if cut {
                return Err(too_big(MAX_EMAIL + 1));
            }
            Ok(bytes)
        }
        _ => Err(bad("send the message as text or as base64 (one of them)")),
    }
}

/// The analysis of a message, or a refusal when it is not one.
fn analyzed(bytes: &[u8]) -> ApiResult<email::EmailReport> {
    if bytes.is_empty() {
        return Err(bad("the file is empty"));
    }
    let r = email::analyze(bytes);
    if r.headers.count == 0 {
        return Err(bad("not an e-mail message (no headers found)"));
    }
    Ok(r)
}

fn addr_view(v: &[email::Addr]) -> Vec<Value> {
    v.iter()
        .map(|a| {
            json!({ "display": email::safe(&a.display), "address": email::safe(&a.address),
                    "domain": one_line(&a.domain) })
        })
        .collect()
}

/// The report for the screen: every string from the message without control
/// sequences, URLs (in links, bodies, evidence and notes) defanged, signals
/// first. Nothing in it is a live link.
fn email_view(name: &str, r: &email::EmailReport) -> Value {
    let h = &r.headers;
    let a = &r.authentication;
    let defanged_host = |s: &str| ioc::defang(Kind::Domain, &one_line(s));
    json!({
        "name": one_line(name),
        "size": r.size,
        "sha256": r.sha256,
        "signals": r.signals.iter().map(|s| json!({
            "id": s.id, "description": s.description,
            "evidence": s.evidence.iter().map(|e| email::safe(e)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "headers": {
            "from": addr_view(&h.from), "reply_to": addr_view(&h.reply_to),
            "return_path": email::safe(&h.return_path), "to": addr_view(&h.to),
            "cc": addr_view(&h.cc), "subject": email::safe(&h.subject),
            "date": email::safe(&h.date), "date_iso": h.date_iso,
            "message_id": email::safe(&h.message_id), "count": h.count,
        },
        "authentication": {
            "spf": a.spf, "dkim": a.dkim, "dmarc": a.dmarc,
            "has_authentication_results": a.has_authentication_results,
            "note": email::AUTH_NOTE,
            "results": a.results.iter().map(|x| json!({
                "method": email::safe(&x.method), "result": email::safe(&x.result),
                "source": email::safe(&x.source), "server": email::safe(&x.server),
                "domain": email::safe(&x.domain), "detail": email::safe(&x.detail),
            })).collect::<Vec<_>>(),
        },
        "received": r.received.iter().enumerate().map(|(i, x)| json!({
            "from": email::safe(&x.from), "by": email::safe(&x.by), "ip": one_line(&x.ip),
            "ip_class": x.ip_class, "time": email::safe(&x.time), "time_iso": x.time_iso,
            "first_external": r.first_external_hop == Some(i),
        })).collect::<Vec<_>>(),
        "bodies": r.bodies.iter().map(|b| json!({
            "kind": b.kind, "path": one_line(&b.path), "content_type": one_line(&b.content_type),
            "charset": one_line(&b.charset), "size": b.size, "truncated": b.truncated,
            "text": b.text.lines().map(email::safe).collect::<Vec<_>>().join("\n"),
        })).collect::<Vec<_>>(),
        "links": r.links.iter().map(|l| json!({
            "kind": l.kind, "text": email::safe(&l.text),
            "url": ioc::defang(Kind::Url, &one_line(&l.url)), "host": defanged_host(&l.host),
        })).collect::<Vec<_>>(),
        "attachments": r.attachments.iter().map(|x| json!({
            "path": one_line(&x.path), "filename": email::safe(&x.filename),
            "content_type": one_line(&x.content_type), "disposition": one_line(&x.disposition),
            "size": x.size, "sha256": x.sha256, "md5": x.md5, "truncated": x.truncated,
        })).collect::<Vec<_>>(),
        "indicators": r.indicators.iter().map(|i| {
            let k = Kind::parse(&i.kind).unwrap_or(Kind::Hash);
            json!({ "type": i.kind, "value": ioc::defang(k, &one_line(&i.value)), "count": i.count, "note": i.note })
        }).collect::<Vec<_>>(),
        "notes": r.notes.iter().map(|n| email::safe(n)).collect::<Vec<_>>(),
    })
}

/// `POST /api/soc/email`: `indra ioc email` on the message sent (at most 10 MB,
/// as text or base64). Static: no link is fetched, no attachment opened, and
/// nothing is written.
async fn email_analyze(Json(b): Json<EmailBody>) -> ApiResult<Json<Value>> {
    api_util::blocking(move || {
        let bytes = email_bytes(&b)?;
        let r = analyzed(&bytes)?;
        Ok(Json(email_view(&b.name, &r)))
    })
    .await
}

/// A safe file name for a saved message: letters, digits, `.`, `-` and `_`,
/// ending in `.eml`, never hidden.
fn eml_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let base = base
        .strip_suffix(".eml")
        .or_else(|| base.strip_suffix(".EML"))
        .unwrap_or(base);
    let mut s: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    s = s.trim_matches(['.', '-']).chars().take(80).collect();
    if s.is_empty() {
        s = "message".into();
    }
    format!("{}.eml", s)
}

/// `POST /api/soc/email/save?h=&target=`: save the message under
/// `phishing/inbox/` of the target, for `sh-phishing-triage` (which needs
/// the file on disk). Never overwrites: a taken name gets `-2`, `-3`, ...
async fn email_save(
    State(app): State<Arc<App>>,
    Query(t): Query<api_util::TargetQ>,
    Json(b): Json<EmailBody>,
) -> ApiResult<Json<Value>> {
    api_util::writable(&app)?;
    let dir = api_util::target_dir(&app, t.h.as_deref(), t.target)?;
    api_util::blocking(move || {
        let bytes = email_bytes(&b)?;
        analyzed(&bytes)?;
        let name = eml_name(&b.name);
        let stem = name.trim_end_matches(".eml").to_string();
        for i in 1..1000 {
            let file = if i == 1 {
                name.clone()
            } else {
                format!("{}-{}.eml", stem, i)
            };
            let rel = format!("phishing/inbox/{}", file);
            let p = api_util::confined_new(&dir, &rel, &["phishing"])?;
            if std::fs::symlink_metadata(&p).is_ok() {
                continue;
            }
            use std::io::Write;
            let mut f = match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(api_util::internal(e.to_string())),
            };
            f.write_all(&bytes)
                .map_err(|e| api_util::internal(e.to_string()))?;
            return Ok(Json(json!({
                "rel": rel, "path": p.display().to_string(),
                "target": dir.display().to_string(), "size": bytes.len(),
            })));
        }
        Err(forbidden("too many saved messages with that name"))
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
    use std::path::{Path, PathBuf};
    use tower::ServiceExt;

    const TOKEN: &str = "soc-test-token-0123456789abcdef";
    const AUTH: (&str, &str) = ("authorization", "Bearer soc-test-token-0123456789abcdef");

    fn iso(secs: u64) -> String {
        crate::mem::time::format_unix(secs)
    }

    /// A console with one `files` data source (JSON lines, times relative
    /// to now) and one target folder, loaded through the config file as
    /// `indra serve` does.
    fn fixture(name: &str, read_only: bool) -> (Arc<App>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("indra-soc-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("target")).unwrap();
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        let now = crate::deck::engage::now();
        let ev = |t: u64, host: &str, rule: &str, level: u64, mitre: &str| {
            let m = if mitre.is_empty() {
                String::new()
            } else {
                format!(", \"mitre\": {{\"id\": [\"{}\"]}}", mitre)
            };
            format!(
                "{{\"@timestamp\": \"{}\", \"agent\": {{\"name\": \"{}\"}}, \"rule\": {{\"description\": \"{}\", \"level\": {}{}}}, \"full_log\": \"{} on {} from 203.0.113.9\"}}\n",
                iso(t), host, rule, level, m, rule, host
            )
        };
        let mut lines = String::new();
        // The baseline: web-01 and db-02 (silent now), an old rule.
        for i in 0..10 {
            lines.push_str(&ev(
                now - 30 * 3600 - i * 3600,
                "web-01",
                "ssh login",
                3,
                "",
            ));
            lines.push_str(&ev(now - 40 * 3600 - i * 3600, "db-02", "ssh login", 3, ""));
        }
        lines.push_str(&ev(now - 60 * 3600, "web-01", "Old VPN alert", 6, ""));
        // Now: a new rule and host, a gap of over an hour on web-01.
        lines.push_str(&ev(now - 5 * 3600, "web-01", "ssh login", 3, ""));
        lines.push_str(&ev(
            now - 3 * 3600,
            "web-01",
            "Webshell detected",
            12,
            "T1505.003",
        ));
        lines.push_str(&ev(
            now - 3 * 3600 + 30,
            "newhost-9",
            "Webshell detected",
            10,
            "T1505.003",
        ));
        // Log text with a terminal escape sequence.
        lines.push_str(&format!(
            "{{\"@timestamp\": \"{}\", \"message\": \"plain \\u001b[31mred\\u001b[0m text\", \"host\": {{\"name\": \"web-01\"}}}}\n",
            iso(now - 2 * 3600)
        ));
        std::fs::write(dir.join("logs/events.jsonl"), lines).unwrap();
        let toml = format!(
            "[[tool]]\nname = \"logs\"\nkind = \"files\"\npaths = [{:?}]\n\n[[tool]]\nname = \"off\"\nkind = \"files\"\ndisabled = true\npaths = [{:?}]\n",
            dir.join("logs/events.jsonl").display().to_string(),
            dir.join("logs/events.jsonl").display().to_string()
        );
        std::fs::write(dir.join("indra.toml"), toml).unwrap();
        let mut s = crate::deck::config::load(crate::deck::config::LoadOptions {
            config: Some(dir.join("indra.toml")),
            targets: vec![dir.join("target")],
            bind: None,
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
        s.read_only = read_only;
        assert_eq!(s.siem.len(), 2, "two data sources");
        (App::new(s, TOKEN.into(), true), dir)
    }

    async fn call(
        app: &Arc<App>,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, String) {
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
                // Same-origin writes: the browser sends its origin.
                b = b.header("origin", "http://127.0.0.1:7878");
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

    async fn get_ok(app: &Arc<App>, uri: &str) -> Value {
        let (s, _, b) = call(app, "GET", uri, &[AUTH], None).await;
        assert_eq!(s, StatusCode::OK, "{}: {}", uri, b);
        serde_json::from_str(&b).unwrap()
    }

    async fn post(app: &Arc<App>, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, _, b) = call(app, "POST", uri, &[AUTH], Some(body)).await;
        (s, serde_json::from_str(&b).unwrap_or(json!({ "raw": b })))
    }

    #[tokio::test]
    async fn summary_compare_silent() {
        let (app, dir) = fixture("sum", false);
        let v = get_ok(&app, "/api/soc/summary?source=logs&since=24h").await;
        let s = &v["summary"];
        assert_eq!(s["total"], 4, "{}", v);
        assert_eq!(s["limit_reached"], false);
        assert_eq!(s["by_rule"][0]["rule"], "Webshell detected");
        assert!(s["by_host"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["host"] == "newhost-9"));
        assert!(!s["per_hour"].as_array().unwrap().is_empty());
        // The message without a rule is counted; its text never carries ESC.
        assert!(!v.to_string().contains("\\u001b"));
        let v7 = get_ok(&app, "/api/soc/summary?source=logs&since=7d").await;
        assert_eq!(v7["summary"]["total"], 25);
        // An empty window.
        let e = get_ok(&app, "/api/soc/summary?source=logs&since=30d&until=20d").await;
        assert_eq!(e["summary"]["total"], 0);

        let c = get_ok(&app, "/api/soc/compare?source=logs&since=24h&baseline=7d").await;
        let cmp = &c["compare"];
        assert_eq!(cmp["new_rules"][0]["rule"], "Webshell detected", "{}", c);
        assert_eq!(cmp["new_hosts"][0]["host"], "newhost-9");
        assert_eq!(cmp["gone_rules"][0]["rule"], "Old VPN alert");
        assert_eq!(c["limit"], 2000);
        assert!(c["notes"].as_array().unwrap().is_empty());

        let sl = get_ok(&app, "/api/soc/silent?source=logs&since=24h&baseline=7d").await;
        assert_eq!(sl["silent"]["silent"][0]["host"], "db-02", "{}", sl);
        assert_eq!(sl["silent"]["silent"][0]["baseline_events"], 10);

        // Bad parameters and unknown or disabled sources.
        for (uri, want) in [
            (
                "/api/soc/summary?source=logs&since=soon",
                StatusCode::BAD_REQUEST,
            ),
            ("/api/soc/summary?source=nope", StatusCode::NOT_FOUND),
            ("/api/soc/summary?source=off", StatusCode::BAD_REQUEST),
            ("/api/soc/summary", StatusCode::BAD_REQUEST),
            (
                "/api/soc/compare?source=logs&baseline=x",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/api/soc/silent?source=logs&since=0",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (s, _, b) = call(&app, "GET", uri, &[AUTH], None).await;
            assert_eq!(s, want, "{}: {}", uri, b);
        }
        let (_, _, b) = call(&app, "GET", "/api/soc/summary?source=nope", &[AUTH], None).await;
        assert!(b.contains("files"), "the error names the kinds: {}", b);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn timeline_and_search() {
        let (app, dir) = fixture("tl", false);
        let v = get_ok(&app, "/api/soc/timeline?source=logs&host=web-01&since=24h").await;
        let rows = v["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 3, "{}", v);
        assert!(rows.iter().all(|r| r["host"] == "web-01"));
        // The gap between the ssh login (5h ago) and the web shell (3h ago).
        assert_eq!(rows[1]["gap"], "2h 00m");
        assert!(v["markdown"]
            .as_str()
            .unwrap()
            .contains("| Time (UTC) | Host | Level | Event | ATT&CK |"));
        assert!(v["markdown"].as_str().unwrap().contains("with no events"));
        // The screen rows lose the escape; the JSON download keeps it.
        assert_eq!(rows[2]["what"], "plain red text");
        assert!(v["timeline"]["events"][2]["what"]
            .as_str()
            .unwrap()
            .contains('\u{1b}'));
        // Around a moment.
        let at = iso(crate::deck::engage::now() - 3 * 3600);
        let v = get_ok(
            &app,
            &format!("/api/soc/timeline?source=logs&around={}&window=30m", at),
        )
        .await;
        assert_eq!(v["rows"].as_array().unwrap().len(), 2, "{}", v);
        let (s, _, _) = call(
            &app,
            "GET",
            &format!("/api/soc/timeline?source=logs&around={}&since=1h", at),
            &[AUTH],
            None,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "around and since together");

        let v = get_ok(&app, "/api/soc/search?source=logs&query=webshell&since=24h").await;
        assert_eq!(v["events"].as_array().unwrap().len(), 2, "{}", v);
        assert!(v["note"].is_null());
        assert!(v["events"][0]["raw"].as_str().unwrap().contains("Webshell"));
        // A field:value query on a log-file source: the note the CLI prints.
        let v = get_ok(
            &app,
            "/api/soc/search?source=logs&query=agent.name:web-01&since=7d",
        )
        .await;
        assert!(v["note"]
            .as_str()
            .unwrap()
            .contains("is searched as literal text, not as a field"));
        // The limit: counts are then lower bounds.
        let v = get_ok(&app, "/api/soc/search?source=logs&since=7d&limit=3").await;
        assert_eq!(v["limit_reached"], true);
        assert!(v["notes"][0].as_str().unwrap().contains("lower bounds"));
        // The raw record of the escaped message is shown escaped, never raw.
        let v = get_ok(&app, "/api/soc/search?source=logs&query=plain&since=24h").await;
        let raw = v["events"][0]["raw"].as_str().unwrap();
        assert!(
            !raw.contains('\u{1b}') && raw.contains("\\u001b"),
            "{}",
            raw
        );
        assert!(!v["events"][0]["message"]
            .as_str()
            .unwrap()
            .contains('\u{1b}'));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn indicators_extract_export_sweep() {
        let (app, dir) = fixture("ioc", false);
        let text = "saw hxxp://evil[.]example/a from 203.0.113.9 and 10.0.0.5, cve-2024-3094";
        let (s, v) = post(&app, "/api/soc/ioc/extract", json!({ "text": text })).await;
        assert_eq!(s, StatusCode::OK, "{}", v);
        let list = v["indicators"].as_array().unwrap();
        let url = list.iter().find(|i| i["type"] == "url").unwrap();
        assert_eq!(url["value"], "http://evil.example/a");
        assert_eq!(url["defanged"], "hxxp://evil[.]example/a");
        let (_, v) = post(
            &app,
            "/api/soc/ioc/extract",
            json!({ "text": text, "types": ["ip"], "public_only": true }),
        )
        .await;
        assert_eq!(v["count"], 0, "203.0.113.9 is documentation: {}", v);
        for (format, defang, needle) in [
            ("csv", true, "type,value,count,note"),
            ("json", false, "\"type\": \"cve\""),
            ("stix", false, "\"type\": \"bundle\""),
        ] {
            let (s, v) = post(
                &app,
                "/api/soc/ioc/export",
                json!({ "text": text, "format": format, "defang": defang }),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{}: {}", format, v);
            assert!(v["body"].as_str().unwrap().contains(needle), "{}", v);
        }
        let (s, _) = post(
            &app,
            "/api/soc/ioc/export",
            json!({ "text": text, "format": "stix", "defang": true }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = post(
            &app,
            "/api/soc/ioc/export",
            json!({ "text": text, "format": "xml" }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // The size cap on pasted text.
        let big = "a".repeat(ioc::MAX_TEXT + 1);
        let (s, _) = post(&app, "/api/soc/ioc/extract", json!({ "text": big })).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);

        let (s, v) = post(
            &app,
            "/api/soc/ioc/sweep",
            json!({ "source": "logs", "text": "203.0.113.9 and 198.51.100.77", "since": "7d" }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", v);
        assert_eq!(v["searched"], 2);
        assert_eq!(v["hits"][0]["value"], "203.0.113.9");
        assert_eq!(v["hits"][0]["defanged"], "203[.]0[.]113[.]9");
        assert_eq!(v["no_hits"][0]["value"], "198.51.100.77");
        let (s, _) = post(
            &app,
            "/api/soc/ioc/sweep",
            json!({ "source": "logs", "text": "nothing here" }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(dir);
    }

    const PHISH: &str = "Return-Path: <bounce@mailer.example.net>\r\nFrom: \"PayPal Support\" <support@paypa1-secure.example.com>\r\nReply-To: billing@other.example.org\r\nTo: undisclosed-recipients:;\r\nSubject: Urgent: verify your account\r\nDate: Mon, 7 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@y>\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Click <a href=\"http://198.51.100.7/login\">https://www.paypal.com/</a> now \x1b[31m</p>\r\n";

    #[tokio::test]
    async fn email_analysis_and_cap() {
        let (app, dir) = fixture("eml", false);
        let (s, v) = post(
            &app,
            "/api/soc/email",
            json!({ "name": "x.eml", "text": PHISH }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", v);
        let ids: Vec<&str> = v["signals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap())
            .collect();
        for want in [
            "reply-to-differs",
            "link-text-mismatch",
            "ip-url",
            "auth-missing",
        ] {
            assert!(ids.contains(&want), "{} in {:?}", want, ids);
        }
        // Links are defanged, never live; no escape sequence survives.
        let link = &v["links"][0];
        assert_eq!(link["url"], "hxxp://198[.]51[.]100[.]7/login");
        assert!(link["text"].as_str().unwrap().starts_with("hxxps://"));
        assert!(!v["links"].to_string().contains("http"), "{}", v);
        assert!(!v["bodies"].to_string().contains("http"), "{}", v);
        assert!(!v.to_string().contains("\\u001b"));
        // Base64, as the page sends a file.
        let b64 = {
            const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut o = String::new();
            for c in PHISH.as_bytes().chunks(3) {
                let n = (c[0] as u32) << 16
                    | (*c.get(1).unwrap_or(&0) as u32) << 8
                    | *c.get(2).unwrap_or(&0) as u32;
                for i in 0..4 {
                    if i <= c.len() {
                        o.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                    } else {
                        o.push('=');
                    }
                }
            }
            o
        };
        let (s, v2) = post(
            &app,
            "/api/soc/email",
            json!({ "name": "x.eml", "base64": b64 }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", v2);
        assert_eq!(v2["sha256"], v["sha256"]);
        // Not a message, nothing, both, and too large.
        for body in [
            json!({ "name": "a.eml", "text": "just some words" }),
            json!({ "name": "a.eml" }),
            json!({ "name": "a.eml", "text": PHISH, "base64": "QQ==" }),
        ] {
            let (s, _) = post(&app, "/api/soc/email", body).await;
            assert_eq!(s, StatusCode::BAD_REQUEST);
        }
        let big = format!("{}{}", PHISH, "x".repeat(MAX_EMAIL));
        let (s, v) = post(
            &app,
            "/api/soc/email",
            json!({ "name": "a.eml", "text": big }),
        )
        .await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{}", v);
        let big = "QUFB".repeat(MAX_EMAIL / 3 + 2);
        let (s, _) = post(
            &app,
            "/api/soc/email",
            json!({ "name": "a.eml", "base64": big }),
        )
        .await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn email_save_is_confined_and_refused_read_only() {
        let (app, dir) = fixture("save", false);
        let t = std::fs::canonicalize(dir.join("target")).unwrap();
        // A name that tries to leave: only its last part, cleaned, is used.
        let (s, v) = post(
            &app,
            "/api/soc/email/save?target=0",
            json!({ "name": "../../evil name.eml", "text": PHISH }),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", v);
        assert_eq!(v["rel"], "phishing/inbox/evil-name.eml");
        let p = PathBuf::from(v["path"].as_str().unwrap());
        assert!(p.starts_with(&t), "{}", p.display());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), PHISH);
        assert!(!dir.join("evil name.eml").exists());
        // Never overwritten.
        let (_, v) = post(
            &app,
            "/api/soc/email/save?target=0",
            json!({ "name": "evil name.eml", "text": PHISH }),
        )
        .await;
        assert_eq!(v["rel"], "phishing/inbox/evil-name-2.eml");
        for (n, want) in [
            ("..", "message.eml"),
            (".hidden.eml", "hidden.eml"),
            ("C:\\x\\y.EML", "y.eml"),
        ] {
            assert_eq!(eml_name(n), want, "{}", n);
        }
        // A symlinked inbox that points out of the target is refused.
        #[cfg(unix)]
        {
            let out = dir.join("outside");
            std::fs::create_dir_all(&out).unwrap();
            let _ = std::fs::remove_dir_all(t.join("phishing"));
            std::fs::create_dir_all(t.join("phishing")).unwrap();
            std::os::unix::fs::symlink(&out, t.join("phishing/inbox")).unwrap();
            let (s, _) = post(
                &app,
                "/api/soc/email/save?target=0",
                json!({ "name": "a.eml", "text": PHISH }),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            assert!(std::fs::read_dir(&out).unwrap().next().is_none());
        }
        // Not a message, too large, a missing target.
        let (s, _) = post(
            &app,
            "/api/soc/email/save?target=0",
            json!({ "name": "a.eml", "text": "words" }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, _) = post(
            &app,
            "/api/soc/email/save?target=3",
            json!({ "name": "a.eml", "text": PHISH }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(dir);

        let (app, dir) = fixture("save-ro", true);
        let (s, v) = post(
            &app,
            "/api/soc/email/save?target=0",
            json!({ "name": "a.eml", "text": PHISH }),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{}", v);
        assert!(!Path::new(&dir.join("target/phishing")).exists());
        // Reading still works when read-only.
        let (s, _) = post(
            &app,
            "/api/soc/email",
            json!({ "name": "a.eml", "text": PHISH }),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        get_ok(&app, "/api/soc/summary?source=logs").await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every endpoint needs the token, and the Operator role even to read.
    #[tokio::test]
    async fn roles_operator_even_to_read() {
        let (app, dir) = fixture("roles", false);
        app.users.add("ada", Role::Admin, "ada-pass-12345").unwrap();
        app.users
            .add("ola", Role::Operator, "ola-pass-12345")
            .unwrap();
        app.users
            .add("vic", Role::Viewer, "vic-pass-12345")
            .unwrap();
        let mut cookies = vec![];
        for (n, pw) in [("ola", "ola-pass-12345"), ("vic", "vic-pass-12345")] {
            let (st, h, b) = call(
                &app,
                "POST",
                "/api/login",
                &[],
                Some(json!({ "name": n, "password": pw })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{}", b);
            cookies.push(
                h[header::SET_COOKIE]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string(),
            );
        }
        let reads = [
            "/api/soc/summary?source=logs",
            "/api/soc/compare?source=logs",
            "/api/soc/silent?source=logs",
            "/api/soc/timeline?source=logs",
            "/api/soc/search?source=logs",
        ];
        let writes: [(&str, Value); 5] = [
            ("/api/soc/ioc/extract", json!({ "text": "1.2.3.4" })),
            (
                "/api/soc/ioc/export",
                json!({ "text": "1.2.3.4", "format": "csv" }),
            ),
            (
                "/api/soc/ioc/sweep",
                json!({ "source": "logs", "text": "1.2.3.4" }),
            ),
            ("/api/soc/email", json!({ "name": "a.eml", "text": PHISH })),
            (
                "/api/soc/email/save?target=0",
                json!({ "name": "a.eml", "text": PHISH }),
            ),
        ];
        for uri in reads {
            assert_eq!(
                call(&app, "GET", uri, &[], None).await.0,
                StatusCode::UNAUTHORIZED,
                "{}",
                uri
            );
            let (s, _, b) = call(&app, "GET", uri, &[("cookie", cookies[0].as_str())], None).await;
            assert_eq!(s, StatusCode::OK, "operator {}: {}", uri, b);
            let (s, _, _) = call(&app, "GET", uri, &[("cookie", cookies[1].as_str())], None).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "viewer {}", uri);
        }
        for (uri, body) in writes {
            assert_eq!(
                call(&app, "POST", uri, &[], Some(body.clone())).await.0,
                StatusCode::UNAUTHORIZED,
                "{}",
                uri
            );
            let (s, _, b) = call(
                &app,
                "POST",
                uri,
                &[("cookie", cookies[0].as_str())],
                Some(body.clone()),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "operator {}: {}", uri, b);
            let (s, _, _) = call(
                &app,
                "POST",
                uri,
                &[("cookie", cookies[1].as_str())],
                Some(body),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "viewer {}", uri);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
