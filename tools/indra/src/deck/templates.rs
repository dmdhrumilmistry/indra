//! Workflow templates and automations.
//!
//! Templates are reusable workflows shipped in the binary
//! (`templates/workflows/<id>.toml`), never active until someone adopts one:
//! `indra workflow add <id>` or the console saves a copy into indra.toml or
//! a repository, validated like any workflow, and with `enabled = false`
//! when it has a schedule or a trigger (unless asked to enable it), so
//! adopting a template never starts spending by itself.
//!
//! A template file is a `[template]` table followed by exactly one
//! workflow in the shape of a repository workflow file:
//!
//! ```toml
//! [template]
//! title = "Phishing inbox"
//! category = "soc"            # appsec | detection | soc | incident | supply-chain | automation | general
//! summary = "One or two sentences."
//! needs = ["the indra plugin", "a data source"]
//! inputs_hint = "optional: what to set before enabling it"
//!
//! [[workflow]]
//! name = "phishing-inbox"     # the same as the file name
//! ...
//! ```
//!
//! Automations are the workflows that run by themselves (a schedule or a
//! trigger): `GET /api/automations` lists them with what they did last, and
//! `POST /api/automations/{name}` turns one on or off.

use crate::deck::config::{self, LoadOptions, RepoFile, Settings, WorkflowCfg};
use crate::deck::web::{bad, forbidden, internal, not_found, ApiResult, App};
use axum::extract::{Path as UrlPath, State};
use axum::routing::{get as route_get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

pub const CATEGORIES: [&str; 7] = [
    "appsec",
    "detection",
    "soc",
    "incident",
    "supply-chain",
    "automation",
    "general",
];

/// Every template file, embedded. A new file in `templates/workflows/` is
/// added here too (a test checks that none is missing).
pub const FILES: &[(&str, &str)] = &[
    (
        "nightly-security-review",
        include_str!("../../templates/workflows/nightly-security-review.toml"),
    ),
    (
        "soc-shift-start",
        include_str!("../../templates/workflows/soc-shift-start.toml"),
    ),
    (
        "phishing-inbox",
        include_str!("../../templates/workflows/phishing-inbox.toml"),
    ),
    (
        "alert-triage-on-high",
        include_str!("../../templates/workflows/alert-triage-on-high.toml"),
    ),
    (
        "access-control-map",
        include_str!("../../templates/workflows/access-control-map.toml"),
    ),
    (
        "autopilot-on-request",
        include_str!("../../templates/workflows/autopilot-on-request.toml"),
    ),
    (
        "daily-dependency-audit",
        include_str!("../../templates/workflows/daily-dependency-audit.toml"),
    ),
    (
        "detection-gap-review",
        include_str!("../../templates/workflows/detection-gap-review.toml"),
    ),
    (
        "detection-rules-ci",
        include_str!("../../templates/workflows/detection-rules-ci.toml"),
    ),
    (
        "disclosure-inbox",
        include_str!("../../templates/workflows/disclosure-inbox.toml"),
    ),
    (
        "fix-then-retest",
        include_str!("../../templates/workflows/fix-then-retest.toml"),
    ),
    (
        "incident-kickoff",
        include_str!("../../templates/workflows/incident-kickoff.toml"),
    ),
    (
        "ioc-sweep-on-drop",
        include_str!("../../templates/workflows/ioc-sweep-on-drop.toml"),
    ),
    (
        "new-cve-response",
        include_str!("../../templates/workflows/new-cve-response.toml"),
    ),
    (
        "nightly-autopilot-shift",
        include_str!("../../templates/workflows/nightly-autopilot-shift.toml"),
    ),
    (
        "post-incident-hardening",
        include_str!("../../templates/workflows/post-incident-hardening.toml"),
    ),
    (
        "pr-security-gate",
        include_str!("../../templates/workflows/pr-security-gate.toml"),
    ),
    (
        "purple-team-loop",
        include_str!("../../templates/workflows/purple-team-loop.toml"),
    ),
    (
        "scanner-results-triage",
        include_str!("../../templates/workflows/scanner-results-triage.toml"),
    ),
    (
        "soc-handover",
        include_str!("../../templates/workflows/soc-handover.toml"),
    ),
    (
        "weekly-full-review",
        include_str!("../../templates/workflows/weekly-full-review.toml"),
    ),
    (
        "weekly-threat-hunt",
        include_str!("../../templates/workflows/weekly-threat-hunt.toml"),
    ),
];

/// A template's `[template]` table.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub title: String,
    pub category: String,
    pub summary: String,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs_hint: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateFile {
    template: Meta,
    #[serde(default)]
    workflow: Vec<WorkflowCfg>,
}

#[derive(Debug, Clone)]
pub struct Template {
    pub id: String,
    pub meta: Meta,
    pub workflow: WorkflowCfg,
    /// The file as shipped.
    pub text: &'static str,
}

/// Parse and check a template file: its `[template]` table, exactly one
/// workflow named like the file, and the workflow valid on its own.
pub fn parse(id: &str, text: &'static str) -> Result<Template, String> {
    let at = |m: String| format!("template '{}': {}", id, m);
    let f: TemplateFile = toml::from_str(text).map_err(|e| at(e.to_string()))?;
    let m = &f.template;
    if m.title.trim().is_empty() || m.title.len() > 80 {
        return Err(at("title must be 1 to 80 characters".into()));
    }
    if !CATEGORIES.contains(&m.category.as_str()) {
        return Err(at(format!(
            "category must be one of {}",
            CATEGORIES.join(", ")
        )));
    }
    if m.summary.trim().is_empty() || m.summary.len() > 400 {
        return Err(at(
            "summary must be one or two sentences (at most 400 characters)".into(),
        ));
    }
    if m.needs.len() > 10 || m.needs.iter().any(|n| n.trim().is_empty() || n.len() > 60) {
        return Err(at("needs is a list of up to 10 short strings".into()));
    }
    if m.inputs_hint.as_ref().is_some_and(|h| h.len() > 400) {
        return Err(at("inputs_hint is at most 400 characters".into()));
    }
    if f.workflow.len() != 1 {
        return Err(at(format!(
            "it must hold exactly one [[workflow]] (it has {})",
            f.workflow.len()
        )));
    }
    let w = f.workflow[0].clone();
    if w.name != id {
        return Err(at(format!(
            "the workflow is named '{}': name it like the file, '{}'",
            w.name, id
        )));
    }
    // Checked as `indra serve` would, once its steps get their defaults.
    let mut x = config::expand_workflow(&w, &[], &[]).map_err(&at)?;
    for t in &mut x.tasks {
        if t.target.trim().is_empty() {
            t.target = ".".into();
        }
    }
    config::validate_workflow(&x, &[]).map_err(&at)?;
    config::validate_inputs(&x).map_err(&at)?;
    Ok(Template {
        id: id.to_string(),
        meta: f.template,
        workflow: w,
        text,
    })
}

/// Every template, in id order (one that does not parse is left out; the
/// tests make sure there is none).
pub fn all() -> Vec<Template> {
    let mut v: Vec<Template> = FILES
        .iter()
        .filter_map(|(id, t)| parse(id, t).ok())
        .collect();
    v.sort_by(|a, b| a.id.cmp(&b.id));
    v
}

pub fn get(id: &str) -> Option<Template> {
    FILES
        .iter()
        .find(|(i, _)| *i == id)
        .and_then(|(i, t)| parse(i, t).ok())
}

/// How a template is adopted.
#[derive(Debug, Clone, Default)]
pub struct Adopt {
    /// Its name (default: the template's id).
    pub name: Option<String>,
    /// A repository to save it in (`.indra/workflows/<name>.toml`); None:
    /// this machine's indra.toml.
    pub repo: Option<PathBuf>,
    /// The codebase: the default of its target inputs (so a schedule or a
    /// trigger has one).
    pub target: Option<PathBuf>,
    /// Leave its schedule or trigger on.
    pub enable: bool,
}

/// What was saved.
#[derive(Debug, Clone, Serialize)]
pub struct Adopted {
    pub name: String,
    pub file: PathBuf,
    pub enabled: bool,
    pub automated: bool,
}

/// The workflow a template becomes: renamed, its target inputs defaulting
/// to the codebase, and off unless asked when it would run by itself.
pub fn prepare(t: &Template, a: &Adopt) -> Result<WorkflowCfg, String> {
    let mut w = t.workflow.clone();
    if let Some(n) = a.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        crate::deck::nodes::validate_name(n).map_err(|e| format!("name: {}", e))?;
        w.name = n.to_string();
    }
    if let Some(dir) = &a.target {
        let d = std::fs::canonicalize(dir).unwrap_or(dir.clone());
        for i in w.inputs.iter_mut().filter(|i| i.kind == "target") {
            if i.default.as_deref().is_none_or(|d| d.trim().is_empty()) {
                i.default = Some(d.display().to_string());
            }
        }
    }
    if w.is_automated() {
        w.enabled = if a.enable { None } else { Some(false) };
    }
    Ok(w)
}

/// Save a copy of template `t` as a workflow, validated with the rest of
/// the configuration. A name that is taken is refused.
pub fn adopt(opts: &LoadOptions, t: &Template, a: &Adopt) -> Result<Adopted, String> {
    let w = prepare(t, a)?;
    let s = config::load(opts.clone())?;
    if let Some(x) = s.workflows.iter().find(|x| x.name == w.name) {
        let wh = if x.builtin {
            "built into indra".to_string()
        } else {
            x.source
                .as_ref()
                .map(|p| format!("in {}", p.display()))
                .unwrap_or_else(|| "in indra.toml".into())
        };
        return Err(format!(
            "a workflow named '{}' already exists ({}): choose another name (--name)",
            w.name, wh
        ));
    }
    let loc = match &a.repo {
        None => crate::deck::mcp::location(opts, Some("config"))?,
        Some(r) => crate::deck::mcp::location(opts, Some(&r.display().to_string()))?,
    };
    let text = toml::to_string(&RepoFile {
        workflow: vec![w.clone()],
        component: vec![],
    })
    .map_err(|e| e.to_string())?;
    let (_, files) = crate::deck::mcp::save(opts, &text, &loc)?;
    Ok(Adopted {
        name: w.name.clone(),
        file: files.into_iter().next().unwrap_or_default(),
        enabled: w.is_enabled(),
        automated: w.is_automated(),
    })
}

/// What starts a workflow by itself: schedule | watch | alerts | webhook | after.
pub fn kind(w: &WorkflowCfg) -> Option<&'static str> {
    w.trigger
        .as_ref()
        .and_then(|t| t.kind())
        .or(w.schedule.as_ref().map(|_| "schedule"))
}

/// A template, for the console and `--json`.
pub fn view(t: &Template, s: Option<&Settings>) -> Value {
    let w = &t.workflow;
    json!({
        "id": t.id,
        "title": t.meta.title,
        "category": t.meta.category,
        "summary": t.meta.summary,
        "needs": t.meta.needs,
        "inputs_hint": t.meta.inputs_hint,
        "workflow": w.name,
        "description": w.description,
        "kind": kind(w),
        "schedule": w.schedule,
        "schedule_text": w.schedule.as_deref().map(crate::deck::cron::describe),
        "trigger": w.trigger,
        "trigger_text": s.and_then(|s| crate::deck::triggers::describe(s, w)).or_else(|| w.trigger.as_ref().map(|_| trigger_words(w))),
        "budget_usd": w.budget_usd,
        "notify": w.notify.is_some(),
        "steps": w.tasks.len(),
        "inputs": w.inputs.iter().map(|i| json!({
            "name": i.name, "label": i.label, "kind": if i.kind.is_empty() { "text" } else { i.kind.as_str() },
            "required": i.required, "default": i.default, "help": i.help,
        })).collect::<Vec<_>>(),
        "adopted": s.is_some_and(|s| s.workflows.iter().any(|x| x.name == w.name)),
    })
}

/// A trigger in words without settings (no folder to resolve a watch in).
fn trigger_words(w: &WorkflowCfg) -> String {
    let Some(t) = &w.trigger else {
        return String::new();
    };
    if let Some(g) = &t.watch {
        format!("when a new file matches {}", g)
    } else if let Some(a) = &t.alerts {
        format!("on alerts from '{}'", a.source)
    } else if t.webhook.is_some() {
        format!("when POST /hooks/{} is called with its secret", w.name)
    } else {
        format!("after '{}'", t.after.clone().unwrap_or_default())
    }
}

// ---- the console's API --------------------------------------------------------------

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/workflow-templates", route_get(list))
        .route("/api/workflow-templates/{id}", route_get(one))
        .route("/api/workflow-templates/{id}/adopt", post(adopt_api))
        .route("/api/automations", route_get(automations))
        .route("/api/automations/{name}", post(automation_set))
}

/// Where a template can be saved: indra.toml, or a known repository.
fn locations(s: &Settings) -> Value {
    let mut v = vec![json!({ "to": "config", "label": format!("indra.toml ({})",
        s.config_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "created on first save".into())) })];
    for d in &s.repo_dirs {
        v.push(json!({ "to": "repo", "target": d.display().to_string(),
                       "label": format!("{}/.indra/workflows/", d.display()) }));
    }
    json!(v)
}

async fn list(State(app): State<Arc<App>>) -> Json<Value> {
    // A repository's workflow files may have changed (a git pull): as on the
    // Workflows list, so "already added" is current.
    crate::deck::web::refresh_repo_workflows(&app);
    let s = app.settings();
    Json(json!({
        "templates": all().iter().map(|t| view(t, Some(&s))).collect::<Vec<_>>(),
        "categories": CATEGORIES,
        "locations": locations(&s),
        "targets": s.repo_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(),
        "editable": app.config.as_ref().map(|c| c.locked.is_none()).unwrap_or(false) && !s.read_only,
    }))
}

async fn one(State(app): State<Arc<App>>, UrlPath(id): UrlPath<String>) -> ApiResult<Json<Value>> {
    let t = get(&id).ok_or_else(|| not_found("no such template"))?;
    let s = app.settings();
    let mut v = view(&t, Some(&s));
    v["toml"] = json!(t.text);
    v["definition"] = json!(t.workflow);
    Ok(Json(v))
}

#[derive(Deserialize)]
struct AdoptReq {
    #[serde(default)]
    name: Option<String>,
    /// "config" (default) or "repo".
    #[serde(default)]
    to: Option<String>,
    /// The codebase: a harness target or root this console knows. Required
    /// for "repo" (the repository it is saved in).
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    enable: bool,
}

/// A known repository or target, by its path.
fn known_dir(s: &Settings, raw: &str) -> ApiResult<PathBuf> {
    let want = PathBuf::from(raw);
    let want = std::fs::canonicalize(&want).unwrap_or(want);
    s.repo_dirs
        .iter()
        .find(|d| **d == want)
        .cloned()
        .ok_or_else(|| bad("target must be one of this console's targets or harness roots"))
}

async fn adopt_api(
    State(app): State<Arc<App>>,
    UrlPath(id): UrlPath<String>,
    Json(r): Json<AdoptReq>,
) -> ApiResult<Json<Value>> {
    let t = get(&id).ok_or_else(|| not_found("no such template"))?;
    if app.settings().read_only {
        return Err(forbidden("indra is running read-only"));
    }
    let c = crate::deck::web::config_access(&app)?;
    if let Some(why) = &c.locked {
        return Err(forbidden(why.clone()));
    }
    let s = app.settings();
    let target = r
        .target
        .as_deref()
        .filter(|x| !x.trim().is_empty())
        .map(|x| known_dir(&s, x))
        .transpose()?;
    let repo = match r.to.as_deref().unwrap_or("config") {
        "config" => None,
        "repo" => Some(
            target
                .clone()
                .ok_or_else(|| bad("saving to a repository needs target: the repository"))?,
        ),
        _ => return Err(bad("to must be config or repo")),
    };
    let a = Adopt {
        name: r.name,
        repo,
        target,
        enable: r.enable,
    };
    let opts = c.opts.clone();
    let done = {
        let _one = c.saving.lock().unwrap_or_else(|e| e.into_inner());
        let res = adopt(&opts, &t, &a).map_err(bad)?;
        crate::deck::web::reload_settings(&app, c)?;
        res
    };
    let s = app.settings();
    let problem = s
        .workflow_errors
        .iter()
        .find(|e| e.starts_with(&done.file.display().to_string()))
        .cloned();
    Ok(Json(json!({
        "name": done.name, "file": done.file.display().to_string(), "enabled": done.enabled,
        "automated": done.automated, "problem": problem,
    })))
}

/// One automation, as the console shows it.
pub fn automation(app: &App, s: &Settings, w: &WorkflowCfg) -> Value {
    let st = app.triggers.status(&w.name);
    let t = crate::deck::runs::now();
    let next_due = if !w.is_enabled() {
        None
    } else if let Some(sc) = &w.schedule {
        crate::deck::cron::next_due(sc, t)
    } else if let Some(a) = w.trigger.as_ref().and_then(|x| x.alerts.as_ref()) {
        Some(
            st.last_check
                .map(|c| c + a.every_secs())
                .unwrap_or(t)
                .max(t),
        )
    } else if w.trigger.as_ref().is_some_and(|x| x.watch.is_some()) {
        Some(
            st.last_check
                .map(|c| c + crate::deck::triggers::WATCH_SECS)
                .unwrap_or(t)
                .max(t),
        )
    } else {
        None
    };
    let last_run = app
        .engine
        .list()
        .into_iter()
        .find(|r| r.name == w.name)
        .map(|r| {
            json!({ "id": r.id, "status": r.status, "started": r.started, "ended": r.ended,
                         "trigger": r.trigger.as_ref().map(|x| x.kind.clone()) })
        });
    let hook = w.trigger.as_ref().and_then(|x| x.webhook.as_ref()).map(|_| {
        let reg = crate::deck::triggers::hook_secret(s, w);
        json!({
            "path": format!("/hooks/{}", w.name),
            "registered": reg.is_ok() && w.is_enabled(),
            "problem": reg.err(),
            "headers": ["X-Indra-Token: <the secret>", "X-Hub-Signature-256: sha256=<hex HMAC-SHA256 of the body, keyed with the secret>"],
            "max_body": crate::deck::triggers::HOOK_MAX_BYTES,
        })
    });
    let problem = hook
        .as_ref()
        .and_then(|h| h["problem"].as_str().map(String::from))
        .or(st.problem.clone());
    json!({
        "name": w.name,
        "description": w.description,
        "source": w.source.as_ref().map(|p| p.display().to_string()),
        "enabled": w.is_enabled(),
        "kind": kind(w),
        "schedule": w.schedule,
        "schedule_text": w.schedule.as_deref().map(crate::deck::cron::describe),
        "trigger": w.trigger,
        "trigger_text": crate::deck::triggers::describe(s, w),
        "max_per_hour": w.trigger.as_ref().filter(|x| x.after.is_none()).map(|x| x.max_per_hour()),
        "fired_this_hour": st.fired_this_hour,
        "last_fired": st.last_fired,
        "next_due": next_due,
        "last_run": last_run,
        "hook": hook,
        "budget_usd": w.budget_usd,
        "notify": w.notify.as_ref().map(|n| n.on().to_string()),
        "problem": problem,
    })
}

async fn automations(State(app): State<Arc<App>>) -> Json<Value> {
    // The view refreshes by itself: a workflow file a git pull changed shows
    // up here as on the Workflows list.
    crate::deck::web::refresh_repo_workflows(&app);
    let s = app.settings();
    let list: Vec<Value> = s
        .workflows
        .iter()
        .filter(|w| w.is_automated())
        .map(|w| automation(&app, &s, w))
        .collect();
    Json(json!({
        "automations": list,
        "read_only": s.read_only,
        "editable": app.config.as_ref().map(|c| c.locked.is_none()).unwrap_or(false) && !s.read_only,
    }))
}

#[derive(Deserialize)]
struct EnableReq {
    enabled: bool,
}

/// Turn an automation on or off where it is defined: indra.toml or its
/// repository file.
async fn automation_set(
    State(app): State<Arc<App>>,
    UrlPath(name): UrlPath<String>,
    Json(r): Json<EnableReq>,
) -> ApiResult<Json<Value>> {
    if app.settings().read_only {
        return Err(forbidden("indra is running read-only"));
    }
    let c = crate::deck::web::config_access(&app)?;
    if let Some(why) = &c.locked {
        return Err(forbidden(why.clone()));
    }
    let s = app.settings();
    let w = s
        .workflows
        .iter()
        .find(|w| w.name == name)
        .ok_or_else(|| not_found("no such workflow"))?;
    if !w.is_automated() {
        return Err(bad(format!(
            "workflow '{}' has no schedule or trigger to turn on or off",
            name
        )));
    }
    let value = if r.enabled { None } else { Some(false) };
    {
        let _one = c.saving.lock().unwrap_or_else(|e| e.into_inner());
        match &w.source {
            Some(f) => {
                let mut rf = config::read_repo_file(f)
                    .map_err(|e| bad(format!("{}: {}", f.display(), e)))?;
                let x = rf
                    .workflow
                    .iter_mut()
                    .find(|x| x.name == name)
                    .ok_or_else(|| bad(format!("{} no longer holds '{}'", f.display(), name)))?;
                x.enabled = value;
                config::write_repo_file(f, &rf).map_err(internal)?;
            }
            None => {
                let (current, _) = crate::deck::confedit::read(&c.path).map_err(internal)?;
                let mut cf = crate::deck::confedit::parse(&current).map_err(bad)?;
                let x = cf
                    .workflow
                    .iter_mut()
                    .find(|x| x.name == name)
                    .ok_or_else(|| bad(format!("'{}' is not in {}", name, c.path.display())))?;
                x.enabled = value;
                let next = crate::deck::confedit::set_section(
                    &current,
                    "workflow",
                    &serde_json::to_value(&cf.workflow).map_err(|e| internal(e.to_string()))?,
                )
                .map_err(bad)?;
                crate::deck::web::check_config(&app, c, &next)?;
                crate::deck::confedit::write_atomic(&c.path, &next).map_err(internal)?;
            }
        }
        crate::deck::web::reload_settings(&app, c)?;
    }
    let s = app.settings();
    let w = s
        .workflows
        .iter()
        .find(|w| w.name == name)
        .ok_or_else(|| internal("the workflow is gone after the save"))?;
    Ok(Json(automation(&app, &s, w)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every file in the folder parses, validates, is embedded, and runs
    /// skills that exist.
    #[test]
    fn every_template_file_is_valid_and_embedded() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/workflows");
        let mut n = 0;
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_none_or(|x| x != "toml") {
                continue;
            }
            n += 1;
            let id = p.file_stem().unwrap().to_string_lossy().to_string();
            let text: &'static str =
                Box::leak(std::fs::read_to_string(&p).unwrap().into_boxed_str());
            let t = parse(&id, text).unwrap_or_else(|e| panic!("{}", e));
            let embedded = FILES.iter().find(|(i, _)| *i == id);
            assert!(
                embedded.is_some_and(|(_, x)| *x == text),
                "{}: add it to templates::FILES",
                id
            );
            for s in text.chars() {
                assert!(s.is_ascii(), "{}: plain ASCII only", id);
            }
            // Its skills exist in the plugin.
            for task in &t.workflow.tasks {
                if let Some(sk) = &task.skill {
                    let f = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../plugins/indra/skills")
                        .join(sk)
                        .join("SKILL.md");
                    assert!(f.is_file(), "{}: no skill {}", id, sk);
                }
            }
            // Adopting it never leaves it running by itself.
            let w = prepare(&t, &Adopt::default()).unwrap();
            assert!(!w.is_automated() || !w.is_enabled(), "{}", id);
        }
        assert_eq!(n, FILES.len(), "every embedded template has its file");
        assert_eq!(all().len(), FILES.len());
    }

    #[test]
    fn template_rules() {
        let ok = "[template]\ntitle = \"T\"\ncategory = \"soc\"\nsummary = \"S.\"\n\n[[workflow]]\nname = \"x\"\nschedule = \"0 9 * * *\"\n[[workflow.task]]\nid = \"a\"\nrun = \"true\"\n";
        let t = parse("x", ok).unwrap();
        assert_eq!(t.meta.category, "soc");
        for (bad, why) in [
            (ok.replace("soc", "sales"), "category"),
            (ok.replace("name = \"x\"", "name = \"y\""), "name it like the file"),
            (ok.replace("title = \"T\"", "title = \"\""), "title"),
            (ok.replace("[template]\n", "[template]\nextra = 1\n"), "unknown field"),
            (format!("{}\n[[workflow]]\nname = \"z\"\n[[workflow.task]]\nid = \"a\"\nrun = \"true\"\n", ok), "exactly one"),
            (ok.replace("run = \"true\"", "run = \"cat {trigger.file}\""), "INDRA_TRIGGER_FILE"),
        ] {
            let leaked: &'static str = Box::leak(bad.into_boxed_str());
            let e = parse("x", leaked).unwrap_err();
            assert!(e.contains(why), "{}: {}", why, e);
        }
        // Adopting: off unless enabled, renamed, its target given.
        let w = prepare(
            &t,
            &Adopt {
                name: Some("mine".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!((w.name.as_str(), w.enabled), ("mine", Some(false)));
        let w = prepare(
            &t,
            &Adopt {
                enable: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(w.enabled, None);
        assert!(prepare(
            &t,
            &Adopt {
                name: Some("bad name".into()),
                ..Default::default()
            }
        )
        .is_err());
    }

    // ---- the API, with roles ----

    async fn call(
        app: &Arc<App>,
        method: &str,
        uri: &str,
        cookie: &str,
        body: Option<Value>,
    ) -> (axum::http::StatusCode, Value) {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "127.0.0.1:7878")
            .header("origin", "http://127.0.0.1:7878");
        if !cookie.is_empty() {
            b = b.header("cookie", cookie);
        }
        let body = match body {
            Some(v) => {
                b = b.header("content-type", "application/json");
                axum::body::Body::from(v.to_string())
            }
            None => axum::body::Body::empty(),
        };
        let res = crate::deck::web::router(app.clone())
            .oneshot(b.body(body).unwrap())
            .await
            .unwrap();
        let st = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes).to_string()));
        (st, v)
    }

    async fn login(app: &Arc<App>, name: &str, pw: &str) -> String {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/login")
            .header("host", "127.0.0.1:7878")
            .header("origin", "http://127.0.0.1:7878")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({ "name": name, "password": pw }).to_string(),
            ))
            .unwrap();
        let res = crate::deck::web::router(app.clone())
            .oneshot(req)
            .await
            .unwrap();
        assert!(
            res.status().is_success(),
            "login {}: {}",
            name,
            res.status()
        );
        res.headers()[axum::http::header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    /// Ends with these path parts, whatever the separator.
    fn ends_with(p: &str, parts: &[&str]) -> bool {
        let want: PathBuf = parts.iter().collect();
        std::path::Path::new(p).ends_with(want)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn templates_and_automations_api() {
        use crate::deck::users::Role;
        use axum::http::StatusCode;
        let dir = std::env::temp_dir().join(format!("indra-tpl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("api")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let path = dir.join("indra.toml");
        std::fs::write(
            &path,
            "# my settings\n[[harness]]\nname = \"indra\"\nroot = \".\"\ntargets = [\"api\"]\n",
        )
        .unwrap();
        let opts = LoadOptions {
            config: Some(path.clone()),
            targets: vec![],
            bind: None,
            read_only: false,
            cwd: dir.clone(),
        };
        let mut s = config::load(opts.clone()).unwrap();
        s.data_dir = dir.join("data");
        let app = App::with_config(
            s,
            "0123456789abcdef0123456789abcdef".into(),
            true,
            Some(crate::deck::web::ConfigAccess {
                opts: opts.clone(),
                path: path.clone(),
                locked: None,
                join_locked: None,
                saving: std::sync::Mutex::new(()),
            }),
        );
        app.users.add("ada", Role::Admin, "ada-pass-12345").unwrap();
        app.users
            .add("vic", Role::Viewer, "vic-pass-12345")
            .unwrap();
        let ada = login(&app, "ada", "ada-pass-12345").await;
        let vic = login(&app, "vic", "vic-pass-12345").await;

        // A viewer lists and reads them.
        let (st, v) = call(&app, "GET", "/api/workflow-templates", &vic, None).await;
        assert_eq!(st, StatusCode::OK, "{}", v);
        let ids: Vec<&str> = v["templates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), FILES.len());
        assert!(ids.contains(&"phishing-inbox"));
        let api = v["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .find(|x| ends_with(x, &["api"]))
            .unwrap();
        let (st, v) = call(
            &app,
            "GET",
            "/api/workflow-templates/phishing-inbox",
            &vic,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["kind"], "watch");
        assert_eq!(v["adopted"], false);
        assert!(v["toml"].as_str().unwrap().contains("[template]"));
        assert_eq!(
            call(&app, "GET", "/api/workflow-templates/nope", &vic, None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        // Only an admin adopts.
        let req = json!({ "to": "config", "target": api });
        let uri = "/api/workflow-templates/phishing-inbox/adopt";
        assert_eq!(
            call(&app, "POST", uri, &vic, Some(req.clone())).await.0,
            StatusCode::FORBIDDEN
        );
        let (st, v) = call(&app, "POST", uri, &ada, Some(req.clone())).await;
        assert_eq!(st, StatusCode::OK, "{}", v);
        assert_eq!(
            (&v["name"], &v["enabled"], &v["automated"]),
            (&json!("phishing-inbox"), &json!(false), &json!(true))
        );
        assert!(ends_with(v["file"].as_str().unwrap(), &["indra.toml"]));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.starts_with("# my settings"),
            "the rest of the file is kept"
        );
        let cf = crate::deck::confedit::parse(&text).unwrap();
        let w = cf
            .workflow
            .iter()
            .find(|w| w.name == "phishing-inbox")
            .unwrap();
        assert_eq!(w.enabled, Some(false), "adopted off");
        let target = w.inputs.iter().find(|i| i.name == "target").unwrap();
        assert!(ends_with(target.default.as_deref().unwrap(), &["api"]));
        // The same name again is refused; another name, into the repository.
        let (st, v) = call(&app, "POST", uri, &ada, Some(req.clone())).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(
            v["error"]
                .as_str()
                .unwrap_or(&v.to_string())
                .contains("already exists"),
            "{}",
            v
        );
        let (st, v) = call(
            &app,
            "POST",
            "/api/workflow-templates/nightly-security-review/adopt",
            &ada,
            Some(json!({ "name": "nightly-api", "to": "repo", "target": api })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{}", v);
        assert!(ends_with(
            v["file"].as_str().unwrap(),
            &["api", ".indra", "workflows", "nightly-api.toml"]
        ));
        assert_eq!(v["enabled"], false);
        for bad in [
            json!({ "to": "repo" }),
            json!({ "to": "elsewhere" }),
            json!({ "to": "repo", "target": dir.join("data").display().to_string() }),
            json!({ "name": "bad name" }),
        ] {
            let (st, v) = call(&app, "POST", uri, &ada, Some(bad.clone())).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{}: {}", bad, v);
        }
        // Automations: what runs by itself, read by a viewer.
        let (st, v) = call(&app, "GET", "/api/automations", &vic, None).await;
        assert_eq!(st, StatusCode::OK);
        let list = v["automations"].as_array().unwrap();
        let names: Vec<&str> = list.iter().map(|a| a["name"].as_str().unwrap()).collect();
        assert_eq!(names.len(), 2, "{:?}", names);
        let ph = list.iter().find(|a| a["name"] == "phishing-inbox").unwrap();
        assert_eq!(
            (&ph["enabled"], &ph["kind"]),
            (&json!(false), &json!("watch"))
        );
        assert!(ph["trigger_text"]
            .as_str()
            .unwrap()
            .contains("phishing/inbox/*.eml"));
        assert!(ph["next_due"].is_null(), "off: nothing is due");
        let ni = list.iter().find(|a| a["name"] == "nightly-api").unwrap();
        assert_eq!(ni["kind"], "schedule");
        assert_eq!(ni["schedule_text"], "every day at 02:15");
        // Turned on by an admin only, where each is defined.
        let on = Some(json!({ "enabled": true }));
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/automations/phishing-inbox",
                &vic,
                on.clone()
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        for n in ["phishing-inbox", "nightly-api"] {
            let (st, v) = call(
                &app,
                "POST",
                &format!("/api/automations/{}", n),
                &ada,
                on.clone(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{}", v);
            assert_eq!(v["enabled"], true);
            assert!(v["next_due"].as_u64().is_some(), "{}", v);
        }
        let cf = crate::deck::confedit::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            cf.workflow
                .iter()
                .find(|w| w.name == "phishing-inbox")
                .unwrap()
                .enabled,
            None
        );
        let rf =
            config::read_repo_file(&dir.join("api/.indra/workflows/nightly-api.toml")).unwrap();
        assert_eq!(rf.workflow[0].enabled, None);
        let (st, v) = call(
            &app,
            "POST",
            "/api/automations/nightly-api",
            &ada,
            Some(json!({ "enabled": false })),
        )
        .await;
        assert_eq!((st, &v["enabled"]), (StatusCode::OK, &json!(false)));
        assert_eq!(
            call(&app, "POST", "/api/automations/nope", &ada, on.clone())
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/automations/security-review",
                &ada,
                on.clone()
            )
            .await
            .0,
            StatusCode::BAD_REQUEST,
            "a workflow that runs only by hand"
        );
        // `indra workflow add` saves the same way, and refuses a name clash.
        let t = get("soc-shift-start").unwrap();
        let a = Adopt {
            target: Some(dir.join("api")),
            ..Default::default()
        };
        let done = adopt(&opts, &t, &a).unwrap();
        assert!(!done.enabled && done.automated);
        let e = adopt(&opts, &t, &a).unwrap_err();
        assert!(e.contains("already exists"), "{}", e);
        let e = adopt(
            &opts,
            &t,
            &Adopt {
                name: Some("security-review".into()),
                ..a.clone()
            },
        )
        .unwrap_err();
        assert!(e.contains("built into indra"), "{}", e);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
