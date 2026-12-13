//! `indra review check`: validate the files of one review run directory.
//!
//! Skills are followed by AI models of very different ability. This checker
//! lets any of them verify its own output mechanically. Every message is
//! literal: it names the file, the line or record id, the field, and what a
//! correct value looks like, so a small model can fix exactly that.

use clap::{Args, ValueEnum};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;

/// The `class` enum of finding-schema.json.
pub const CLASSES: &[&str] = &[
    "access-control",
    "sqli",
    "xss",
    "ssrf",
    "injection",
    "auth",
    "deserialization",
    "path-traversal",
    "secrets",
    "csrf",
    "xxe",
    "open-redirect",
    "crypto",
    "race-conditions",
    "file-upload",
    "prompt-injection",
    "business-logic",
    "ci-cd",
    "misconfig",
    "dependency",
    "other",
];
const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];
const REACHABILITY: &[&str] = &[
    "unauthenticated",
    "authenticated",
    "internal",
    "unreachable",
    "unknown",
];
const VERIFY_STATUSES: &[&str] = &["verified", "false-positive", "needs-runtime"];

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub enum Stage {
    Setup,
    Recon,
    Threat,
    Hunt,
    Chain,
    Verify,
    Report,
    All,
}

const ORDER: [Stage; 7] = [
    Stage::Setup,
    Stage::Recon,
    Stage::Threat,
    Stage::Hunt,
    Stage::Chain,
    Stage::Verify,
    Stage::Report,
];

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Stage::Setup => "setup",
            Stage::Recon => "recon",
            Stage::Threat => "threat",
            Stage::Hunt => "hunt",
            Stage::Chain => "chain",
            Stage::Verify => "verify",
            Stage::Report => "report",
            Stage::All => "all",
        }
    }
}

/// The stages `all` checks, by name and in order (the console shows a chip
/// for each).
pub fn stage_names() -> [&'static str; 7] {
    ORDER.map(Stage::name)
}

#[derive(Args)]
#[command(
    about = "Check a review run's files and say exactly what is missing or wrong",
    long_about = "Check the files of one review run directory (<target>/.security-harness/<run-id>/) \
against the contract in plugins/indra/references/state-files.md and finding-schema.json.\n\n\
Every problem is one line: `<stage>: error|warning: <message>`. The message names the file, the line \
or record id, the field, and what a correct value looks like. Fix exactly what it names and run the \
check again. Exit 1 when there is any error.\n\n\
Stages: setup, recon, threat, hunt, chain, verify, report. The default `all` checks every stage whose \
files exist, in order, and reports the others as `not run yet` (not an error). A stage asked for by \
name must have its files.\n\n\
The target (the codebase the run reviewed) is scope.json's `target` when that folder exists, else \
--target, else the grandparent of the run directory. Quoted evidence is compared with the real file."
)]
pub struct CheckArgs {
    /// The run directory: <target>/.security-harness/<run-id>
    run_dir: PathBuf,
    /// Which stage to check (default: every stage that has files)
    #[arg(long, value_enum, default_value = "all")]
    stage: Stage,
    /// The codebase under review, when scope.json does not name an existing folder
    #[arg(long)]
    target: Option<PathBuf>,
    /// Print {errors, warnings, problems:[{stage,severity,file,id,message}]} as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone)]
pub struct Problem {
    pub stage: &'static str,
    pub severity: &'static str,
    pub file: String,
    pub id: String,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub problems: Vec<Problem>,
    pub not_run: Vec<&'static str>,
}

impl Report {
    pub fn errors(&self) -> usize {
        self.problems
            .iter()
            .filter(|p| p.severity == "error")
            .count()
    }
    pub fn warnings(&self) -> usize {
        self.problems
            .iter()
            .filter(|p| p.severity == "warning")
            .count()
    }
}

pub fn run(a: CheckArgs) -> Result<ExitCode, String> {
    let rep = check_run(&a.run_dir, a.stage, a.target.as_deref())?;
    let (e, w) = (rep.errors(), rep.warnings());
    if a.json {
        let problems: Vec<Value> = rep
            .problems
            .iter()
            .map(|p| {
                json!({"stage": p.stage, "severity": p.severity, "file": p.file,
                       "id": p.id, "message": p.message})
            })
            .collect();
        let v = json!({"errors": e, "warnings": w, "problems": problems, "not_run": rep.not_run});
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    } else {
        for st in ORDER {
            if rep.not_run.contains(&st.name()) {
                println!("{}: not run yet (no files for this stage)", st.name());
            }
            for p in rep.problems.iter().filter(|p| p.stage == st.name()) {
                println!("{}: {}: {}", p.stage, p.severity, p.message);
            }
        }
        println!("{} error(s), {} warning(s)", e, w);
    }
    Ok(if e > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

struct Ctx {
    run: PathBuf,
    target: PathBuf,
    problems: Vec<Problem>,
    files: HashMap<PathBuf, Option<Rc<String>>>,
    id_re: Regex,
    path_line_re: Regex,
}

impl Ctx {
    fn add(&mut self, stage: &'static str, sev: &'static str, file: &str, id: &str, msg: String) {
        self.problems.push(Problem {
            stage,
            severity: sev,
            file: file.to_string(),
            id: id.to_string(),
            message: msg,
        });
    }
    fn err(&mut self, stage: &'static str, file: &str, id: &str, msg: String) {
        self.add(stage, "error", file, id, msg);
    }
    fn warn(&mut self, stage: &'static str, file: &str, id: &str, msg: String) {
        self.add(stage, "warning", file, id, msg);
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.run.join(rel)
    }
    fn exists(&self, rel: &str) -> bool {
        self.path(rel).is_file()
    }

    /// The text of a file under the target (cached).
    fn target_file(&mut self, rel: &str) -> Option<Rc<String>> {
        let p = self.target.join(rel.replace('\\', "/"));
        if let Some(t) = self.files.get(&p) {
            return t.clone();
        }
        let t = std::fs::read(&p)
            .ok()
            .filter(|_| p.is_file())
            .map(|b| Rc::new(String::from_utf8_lossy(&b).into_owned()));
        self.files.insert(p, t.clone());
        t
    }

    /// The text of a run file, or an error saying it is missing.
    fn read_run(&mut self, stage: &'static str, rel: &str, how: &str) -> Option<String> {
        match std::fs::read(self.path(rel)) {
            Ok(b) => Some(String::from_utf8_lossy(&b).into_owned()),
            Err(_) => {
                let run = self.run.display().to_string();
                self.err(
                    stage,
                    rel,
                    "",
                    format!("{rel} is missing from {run}: {how}"),
                );
                None
            }
        }
    }

    /// A run file parsed as a JSON value; problems are reported.
    fn read_json(&mut self, stage: &'static str, rel: &str, how: &str) -> Option<Value> {
        let text = self.read_run(stage, rel, how)?;
        match serde_json::from_str::<Value>(&text) {
            Ok(v) => Some(v),
            Err(e) => {
                self.err(
                    stage,
                    rel,
                    "",
                    format!(
                        "{rel} is not valid JSON (line {}, column {}: {}): rewrite it as one JSON document with no comments and no trailing commas",
                        e.line(),
                        e.column(),
                        e
                    ),
                );
                None
            }
        }
    }

    fn read_json_object(&mut self, stage: &'static str, rel: &str, how: &str) -> Option<Value> {
        let v = self.read_json(stage, rel, how)?;
        if v.is_object() {
            Some(v)
        } else {
            self.err(
                stage,
                rel,
                "",
                format!(
                    "{rel} must be a JSON object (starting with {{), found {}",
                    kind(&v)
                ),
            );
            None
        }
    }

    /// Check `obj.file` and `obj.line` against the target. Returns the file text
    /// when it could be read.
    fn check_file_line(
        &mut self,
        stage: &'static str,
        file: &str,
        id: &str,
        who: &str,
        obj: &Value,
        evidence: Option<&str>,
    ) -> Option<Rc<String>> {
        let rel = match obj.get("file").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => s.to_string(),
            _ => {
                self.err(
                    stage,
                    file,
                    id,
                    format!("{who}: field 'file' must be a non-empty string: the path of the source file, relative to the target"),
                );
                return None;
            }
        };
        let line = obj.get("line").and_then(Value::as_i64).filter(|n| *n >= 1);
        if line.is_none() {
            self.err(
                stage,
                file,
                id,
                format!(
                    "{who}: field 'line' must be a positive integer (1 or more), found {}",
                    show(obj.get("line"))
                ),
            );
        }
        let Some(text) = self.target_file(&rel) else {
            let t = self.target.display().to_string();
            self.err(
                stage,
                file,
                id,
                format!("{who}: file '{rel}' does not exist under the target {t}: fix the path or check that --target points at the reviewed codebase"),
            );
            return None;
        };
        if let Some(n) = line {
            let count = text.lines().count() as i64;
            if n > count {
                let hint = match evidence.and_then(|e| nearest(&quoted_lines(e, &text), n)) {
                    Some(m) => format!("; the quoted code is at line {m}: set \"line\" to {m}"),
                    None => String::new(),
                };
                self.err(
                    stage,
                    file,
                    id,
                    format!("{who}: line {n} is past the end of '{rel}', which has {count} line(s): cite a line inside the file{hint}"),
                );
            }
        }
        Some(text)
    }
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

fn show(v: Option<&Value>) -> String {
    match v {
        None => "nothing (the field is missing)".into(),
        Some(v) => format!(
            "{} ({})",
            crate::findings::clip(&v.to_string(), 40),
            kind(v)
        ),
    }
}

fn nonempty_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.trim().is_empty())
}

fn words(s: &str) -> usize {
    s.split_whitespace().count()
}

/// The unified check: which stage's files exist.
fn has_files(c: &Ctx, st: Stage) -> bool {
    let any = |names: &[&str]| names.iter().any(|n| c.exists(n));
    match st {
        Stage::Setup => any(&["scope.json", "capabilities.json"]),
        Stage::Recon => any(&["recon.md", "codebase-map.json"]),
        Stage::Threat => c.exists("threat-model.json") || !focus_files(&c.run).is_empty(),
        Stage::Hunt => any(&["findings.jsonl", "attempts.md"]),
        Stage::Chain => any(&["chains.md"]),
        Stage::Verify => any(&["verified.jsonl"]),
        Stage::Report => {
            c.run.join("reports").is_dir() && {
                let reports = c.run.join("reports");
                std::fs::read_dir(reports)
                    .map(|d| d.flatten().next().is_some())
                    .unwrap_or(false)
            }
        }
        Stage::All => false,
    }
}

fn focus_files(run: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(run)
        .map(|d| {
            d.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with("focus-") && n.ends_with(".md"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The target: scope.json's `target` when that folder exists, else the given
/// one, else the grandparent of the run directory.
fn resolve_target(run: &Path, given: Option<&Path>) -> PathBuf {
    if let Ok(t) = std::fs::read_to_string(run.join("scope.json")) {
        if let Some(p) = serde_json::from_str::<Value>(&t)
            .ok()
            .and_then(|v| v.get("target").and_then(Value::as_str).map(PathBuf::from))
        {
            if p.is_dir() {
                return p;
            }
        }
    }
    if let Some(g) = given {
        return g.to_path_buf();
    }
    run.parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn check_run(run: &Path, stage: Stage, target: Option<&Path>) -> Result<Report, String> {
    if !run.is_dir() {
        return Err(format!(
            "{} is not a directory: pass the run directory, <target>/.security-harness/<run-id>",
            run.display()
        ));
    }
    let run = run.canonicalize().unwrap_or_else(|_| run.to_path_buf());
    let target = resolve_target(&run, target);
    let mut c = Ctx {
        run,
        target,
        problems: Vec::new(),
        files: HashMap::new(),
        id_re: Regex::new(r"^SH-[A-Z0-9]+(-[A-Z0-9]+)*-[0-9]{3,}$").expect("regex"),
        path_line_re: Regex::new(r"[\w./-]+\.\w+:\d+").expect("regex"),
    };
    let mut not_run = Vec::new();
    let stages: Vec<Stage> = if stage == Stage::All {
        ORDER.to_vec()
    } else {
        vec![stage]
    };
    for st in stages {
        if stage == Stage::All && !has_files(&c, st) {
            not_run.push(st.name());
            continue;
        }
        match st {
            Stage::Setup => setup(&mut c),
            Stage::Recon => recon(&mut c),
            Stage::Threat => threat(&mut c),
            Stage::Hunt => hunt(&mut c),
            Stage::Chain => chain(&mut c),
            Stage::Verify => verify(&mut c),
            Stage::Report => report(&mut c),
            Stage::All => {}
        }
    }
    Ok(Report {
        problems: c.problems,
        not_run,
    })
}

// ---------------------------------------------------------------- setup

fn setup(c: &mut Ctx) {
    const S: &str = "setup";
    if let Some(v) = c.read_json_object(
        S,
        "capabilities.json",
        "the orchestrator writes it at Stage 0: {\"graft\": false, \"indra\": true, \"notes\": \"...\"}",
    ) {
        let _ = v;
    }
    let Some(v) = c.read_json_object(
        S,
        "scope.json",
        "the orchestrator writes it at Stage 0: {\"target\": \"/abs/path\", \"run_id\": \"run-YYYYMMDD-HHMMSS\", \"classes\": [\"sqli\"]}",
    ) else {
        return;
    };
    if nonempty_str(v.get("target")).is_none() {
        c.err(S, "scope.json", "", format!("scope.json: field 'target' must be a non-empty string: the absolute path of the codebase under review, found {}", show(v.get("target"))));
    }
    if nonempty_str(v.get("run_id")).is_none() {
        c.err(S, "scope.json", "", format!("scope.json: field 'run_id' must be a non-empty string such as \"run-20260101-120000\", found {}", show(v.get("run_id"))));
    }
    match v.get("classes") {
        Some(Value::Array(a)) => {
            if a.is_empty() {
                c.warn(S, "scope.json", "", "scope.json: 'classes' is empty: fine if recon decides the classes later, otherwise list them, e.g. [\"sqli\",\"xss\"]".into());
            }
            for (i, x) in a.iter().enumerate() {
                match x.as_str() {
                    Some(s) if CLASSES.contains(&s) => {}
                    _ => c.err(S, "scope.json", "", format!("scope.json: classes[{i}] is {}, which is not a known class: use one of {}", show(Some(x)), CLASSES.join(", "))),
                }
            }
        }
        Some(other) => c.err(S, "scope.json", "", format!("scope.json: field 'classes' must be an array of strings, found {}", kind(other))),
        None => c.warn(S, "scope.json", "", "scope.json: field 'classes' is missing: add \"classes\": [\"sqli\", ...] (an empty array is allowed when recon decides later)".into()),
    }
}

// ---------------------------------------------------------------- recon

fn recon(c: &mut Ctx) {
    const S: &str = "recon";
    if let Some(t) = c.read_run(
        S,
        "recon.md",
        "sh-recon writes the human-readable recon report: stack, entry points, trust boundaries, sinks",
    ) {
        let n = words(&t);
        if n < 30 {
            c.err(S, "recon.md", "", format!("recon.md has {n} word(s), at least 30 are required: describe the stack, the entry points, the trust boundaries and the dangerous sinks you found"));
        }
    }
    let Some(m) = c.read_json_object(
        S,
        "codebase-map.json",
        "sh-recon writes the machine map: {\"stack\": {...}, \"entry_points\": [...], \"dangerous_sinks\": [...]}",
    ) else {
        return;
    };
    let f = "codebase-map.json";
    if !m.get("stack").map(|s| s.is_object()).unwrap_or(false) {
        c.err(S, f, "", format!("{f}: field 'stack' must be an object such as {{\"languages\": [\"python\"], \"frameworks\": [\"flask\"]}}, found {}", show(m.get("stack"))));
    }
    match m.get("entry_points") {
        Some(Value::Array(a)) => {
            if a.is_empty() {
                c.warn(S, f, "", format!("{f}: 'entry_points' is empty: list every route, CLI command, queue consumer or job that takes outside input"));
            }
            for (i, e) in a.iter().enumerate() {
                let who = format!("{f} entry_points[{i}]");
                if nonempty_str(e.get("kind")).is_none() {
                    c.err(S, f, "", format!("{who}: field 'kind' must be a non-empty string such as \"http-route\", found {}", show(e.get("kind"))));
                }
                if !e.get("auth_required").map(Value::is_boolean).unwrap_or(false) {
                    c.err(S, f, "", format!("{who}: field 'auth_required' must be true or false, found {}", show(e.get("auth_required"))));
                }
                c.check_file_line(S, f, "", &who, e, None);
            }
        }
        Some(other) => c.err(S, f, "", format!("{f}: field 'entry_points' must be an array, found {}", kind(other))),
        None => c.err(S, f, "", format!("{f}: field 'entry_points' is missing: add \"entry_points\": [ {{\"kind\": \"http-route\", \"file\": \"app/x.py\", \"line\": 10, \"auth_required\": false}} ] (an empty array is only a warning)")),
    }
    match m.get("dangerous_sinks") {
        Some(Value::Array(a)) => {
            for (i, e) in a.iter().enumerate() {
                let who = format!("{f} dangerous_sinks[{i}]");
                match e.get("class").and_then(Value::as_str) {
                    Some(s) if CLASSES.contains(&s) => {}
                    _ => c.err(S, f, "", format!("{who}: field 'class' must be one of {}, found {}", CLASSES.join(", "), show(e.get("class")))),
                }
                c.check_file_line(S, f, "", &who, e, None);
            }
        }
        Some(other) => c.err(S, f, "", format!("{f}: field 'dangerous_sinks' must be an array, found {}", kind(other))),
        None => c.err(S, f, "", format!("{f}: field 'dangerous_sinks' is missing: add \"dangerous_sinks\": [ {{\"class\": \"sqli\", \"file\": \"app/db.py\", \"line\": 88}} ] (use [] only if there are none)")),
    }
}

// ---------------------------------------------------------------- threat

fn threat(c: &mut Ctx) {
    const S: &str = "threat";
    let f = "threat-model.json";
    if let Some(m) = c.read_json_object(
        S,
        f,
        "sh-threat-modeler writes it; the shape is in references/threat-modeling.md section 4",
    ) {
        for key in ["target", "mode", "summary"] {
            if nonempty_str(m.get(key)).is_none() {
                c.err(
                    S,
                    f,
                    "",
                    format!(
                        "{f}: field '{key}' must be a non-empty string, found {}",
                        show(m.get(key))
                    ),
                );
            }
        }
        for key in [
            "actors",
            "assets",
            "elements",
            "flows",
            "boundaries",
            "threats",
            "hunt_plan",
        ] {
            match m.get(key) {
                Some(Value::Array(_)) => {}
                Some(other) => c.err(S, f, "", format!("{f}: field '{key}' must be an array, found {}", kind(other))),
                None => c.err(S, f, "", format!("{f}: required field '{key}' is missing: add \"{key}\": [...] as shown in references/threat-modeling.md{}", if key == "boundaries" { " (the key is 'boundaries', not 'trust_boundaries')" } else { "" })),
            }
        }
    }
    for name in focus_files(&c.run) {
        let empty = std::fs::read_to_string(c.path(&name))
            .map(|t| t.trim().is_empty())
            .unwrap_or(true);
        if empty {
            c.err(S, &name, "", format!("{name} is empty: write the open threats, boundaries, entry points and sinks for this class"));
        }
    }
}

// ---------------------------------------------------------------- hunt

/// True when at least one line of `evidence` (cleaned of line numbers, quote
/// markers and fences) occurs in `file_text`.
#[cfg(test)]
pub fn grounded(evidence: &str, file_text: &str) -> bool {
    !quoted_lines(evidence, file_text).is_empty()
}

/// The 1-based lines of `file_text` that the evidence quotes (sorted, unique).
pub fn quoted_lines(evidence: &str, file_text: &str) -> Vec<usize> {
    let file_lines: Vec<&str> = file_text.lines().collect();
    let mut out: Vec<usize> = Vec::new();
    for raw in evidence.lines() {
        let t = raw.trim();
        if t.starts_with("```") {
            continue;
        }
        // The verifier appends "Not checked: ..." to the same line.
        let t = match t.find("Not checked:") {
            Some(i) => t[..i].trim(),
            None => t,
        };
        for cand in evidence_variants(t) {
            if cand.chars().count() < 8 {
                continue;
            }
            let before = out.len();
            for (i, l) in file_lines.iter().enumerate() {
                if l.contains(cand.as_str()) {
                    out.push(i + 1);
                }
            }
            if out.len() > before {
                break;
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The element of `lines` closest to `n`.
fn nearest(lines: &[usize], n: i64) -> Option<usize> {
    lines.iter().copied().min_by_key(|l| (*l as i64 - n).abs())
}

fn evidence_variants(line: &str) -> Vec<String> {
    let line = line.trim();
    let mut out = vec![line.to_string()];
    let no_markers = strip_markers(line);
    out.push(no_markers.clone());
    // `path/file.py:12: code` or `path/file.py:12 code`
    let mut rest = no_markers.as_str();
    if let Some(i) = rest.find(|ch: char| ch.is_whitespace()) {
        let head = &rest[..i];
        if let Some((p, n)) = head.trim_end_matches(':').rsplit_once(':') {
            if !p.is_empty()
                && p.contains('.')
                && !n.is_empty()
                && n.split('-')
                    .all(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
            {
                rest = rest[i..].trim();
                out.push(rest.to_string());
                out.push(strip_markers(rest));
            }
        }
    }
    out.retain(|s| !s.is_empty());
    out
}

/// Remove a leading `>` or `|` marker and a leading line number such as
/// `12:`, `12 |` or `12 `.
fn strip_markers(s: &str) -> String {
    let mut s = s.trim();
    loop {
        let before = s;
        s = s.trim_start_matches(['>', '|']).trim_start();
        let digits = s.chars().take_while(char::is_ascii_digit).count();
        if digits > 0 {
            let after = &s[digits..];
            if after.starts_with([':', '|']) || after.starts_with(char::is_whitespace) {
                s = after.trim_start_matches([':', '|']).trim_start();
            }
        }
        if s == before {
            break;
        }
    }
    s.to_string()
}

/// Parse a JSONL run file; yields (line number, value) and reports bad lines.
fn read_jsonl(
    c: &mut Ctx,
    stage: &'static str,
    rel: &str,
    required: bool,
    how: &str,
) -> Option<Vec<(usize, Value)>> {
    let text = if required {
        c.read_run(stage, rel, how)?
    } else {
        std::fs::read(c.path(rel))
            .ok()
            .map(|b| String::from_utf8_lossy(&b).into_owned())?
    };
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line.trim()) {
            Ok(v) if v.is_object() => out.push((n, v)),
            Ok(v) => c.err(stage, rel, "", format!("{rel} line {n}: must be one JSON object per line, found {}", kind(&v))),
            Err(e) => c.err(stage, rel, "", format!("{rel} line {n}: not valid JSON ({e}): each line must be one complete JSON object, with no line breaks inside it")),
        }
    }
    Some(out)
}

/// Validate one finding record. Returns its id when it has one.
#[allow(clippy::too_many_arguments)]
fn check_finding(
    c: &mut Ctx,
    stage: &'static str,
    file: &str,
    n: usize,
    v: &Value,
    statuses: &[&str],
    seen: &mut HashSet<String>,
    hunt: bool,
) -> Option<String> {
    let id = v
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let who = if id.is_empty() {
        format!("{file} line {n}")
    } else {
        format!("{file} line {n} ({id})")
    };
    if id.is_empty() {
        c.err(
            stage,
            file,
            "",
            format!("{who}: field 'id' is missing: add \"id\": \"SH-<CLASS>-001\""),
        );
    } else {
        if !c.id_re.is_match(&id) {
            c.err(stage, file, &id, format!("{who}: id '{id}' is not valid: use SH-<CLASS>-<NNN> in capitals with at least 3 digits, e.g. SH-SQLI-001"));
        }
        if !seen.insert(id.clone()) {
            c.err(stage, file, &id, format!("{who}: id '{id}' appears more than once in {file}: ids must be unique, give this finding the next free number"));
        }
    }
    let idr = id.as_str();
    match v.get("class").and_then(Value::as_str) {
        Some(s) if CLASSES.contains(&s) => {}
        _ => c.err(
            stage,
            file,
            idr,
            format!(
                "{who}: field 'class' must be one of {}, found {}",
                CLASSES.join(", "),
                show(v.get("class"))
            ),
        ),
    }
    if nonempty_str(v.get("title")).is_none() {
        c.err(
            stage,
            file,
            idr,
            format!(
                "{who}: field 'title' must be a non-empty string (12 words or fewer), found {}",
                show(v.get("title"))
            ),
        );
    }
    match v.get("severity").and_then(Value::as_str) {
        Some(s) if SEVERITIES.contains(&s) => {}
        _ => c.err(
            stage,
            file,
            idr,
            format!(
                "{who}: field 'severity' must be one of {}, found {}",
                SEVERITIES.join(", "),
                show(v.get("severity"))
            ),
        ),
    }
    match v.get("status").and_then(Value::as_str) {
        Some(s) if statuses.contains(&s) => {}
        _ => c.err(
            stage,
            file,
            idr,
            format!(
                "{who}: field 'status' must be {}, found {}",
                statuses
                    .iter()
                    .map(|s| format!("'{s}'"))
                    .collect::<Vec<_>>()
                    .join(" or "),
                show(v.get("status"))
            ),
        ),
    }
    let conf = v.get("confidence");
    if !conf
        .and_then(|x| x.as_i64())
        .map(|x| (0..=100).contains(&x))
        .unwrap_or(false)
    {
        c.err(stage, file, idr, format!("{who}: field 'confidence' must be an integer from 0 to 100 (for example 85), found {}", show(conf)));
    }
    match v.get("why_it_matters").and_then(Value::as_str) {
        Some(s) if words(s) >= 8 => {}
        other => c.err(stage, file, idr, format!("{who}: field 'why_it_matters' must be a sentence of at least 8 words saying what an attacker gains, found {}", match other { Some(s) => format!("{} word(s)", words(s)), None => show(v.get("why_it_matters")) }))
    }
    let ev = v
        .get("evidence")
        .and_then(Value::as_str)
        .filter(|e| !e.trim().is_empty());
    let text = c.check_file_line(stage, file, idr, &who, v, ev);
    match ev {
        Some(e) => {
            if let Some(t) = text {
                let rel = v.get("file").and_then(Value::as_str).unwrap_or("");
                let q = quoted_lines(e, &t);
                if q.is_empty() {
                    c.err(stage, file, idr, format!("{who}: evidence does not quote the file: copy the vulnerable line(s) from {rel} exactly (at least one line of 8 or more characters must appear verbatim in {rel})"));
                } else if let Some(n) = v.get("line").and_then(Value::as_i64).filter(|n| *n >= 1) {
                    let count = t.lines().count() as i64;
                    if n <= count {
                        if let Some(m) = nearest(&q, n) {
                            if (m as i64 - n).abs() > 3 {
                                c.err(stage, file, idr, format!("{who}: line {n} of {rel} is not the quoted code; the quoted code is at line {m}: set \"line\" to {m}"));
                            }
                        }
                    }
                }
            }
        }
        None => c.err(stage, file, idr, format!("{who}: field 'evidence' must be a non-empty string: paste the vulnerable line(s) from the cited file, found {}", show(v.get("evidence")))),
    }
    // An imported finding (it carries `scanner`) often has no flow: the
    // verifier writes the trace, so it is checked at the verify stage instead.
    if hunt && !v.get("scanner").map(Value::is_object).unwrap_or(false) {
        match v.get("data_flow") {
            Some(Value::Array(a)) if !a.is_empty() => {
                if a.iter().any(|s| !s.is_object()) {
                    c.warn(stage, file, idr, format!("{who}: 'data_flow' steps should be objects {{\"file\": \"app/x.py\", \"line\": 8, \"note\": \"...\"}} (the SARIF report builds its code flow from them), found a step that is {}", kind(a.iter().find(|s| !s.is_object()).unwrap_or(&Value::Null))));
                }
            }
            _ => c.warn(stage, file, idr, format!("{who}: field 'data_flow' is missing or empty: list each hop from source to sink as {{\"file\", \"line\", \"note\"}}")),
        }
    }
    if id.is_empty() {
        None
    } else {
        Some(id)
    }
}

fn hunt(c: &mut Ctx) {
    const S: &str = "hunt";
    let f = "findings.jsonl";
    let mut ids = Vec::new();
    if let Some(rows) = read_jsonl(c, S, f, false, "") {
        let mut seen = HashSet::new();
        for (n, v) in &rows {
            if let Some(id) = check_finding(c, S, f, *n, v, &["candidate"], &mut seen, true) {
                ids.push(id);
            }
        }
    }
    hit_lists(c);
    let a = "attempts.md";
    let Some(text) = c.read_run(
        S,
        a,
        "every hunter appends one block per area searched, even when nothing was found; see the attempts.md format in references/state-files.md",
    ) else {
        return;
    };
    let header = Regex::new(r"^## \[([^\]\s]+)\]\s+\S").expect("regex");
    let header_like = Regex::new(r"^## [a-z0-9-]+(\s|$)").expect("regex");
    struct Block {
        class: String,
        header_line: usize,
        technique: bool,
        scope: bool,
        result: Option<(usize, String)>,
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut results = String::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let t = line.trim();
        if t.starts_with("## ") || t == "##" {
            if let Some(cap) = header.captures(t) {
                blocks.push(Block {
                    class: cap[1].to_string(),
                    header_line: n,
                    technique: false,
                    scope: false,
                    result: None,
                });
            } else {
                let msg = format!("{a} line {n}: block header '{t}' does not match '## [<class>] <area> - <timestamp>': for example '## [sqli] app/db.py - 2026-01-01T12:00'");
                // A header that tries to be a class block is an error; any
                // other section (notes the orchestrator added) is only flagged.
                if t.starts_with("## [") || header_like.is_match(t) {
                    c.err(S, a, "", msg);
                } else {
                    c.warn(S, a, "", msg);
                }
                blocks.push(Block {
                    class: String::new(),
                    header_line: n,
                    technique: true,
                    scope: true,
                    result: Some((n, "found".into())),
                });
            }
        } else if let Some(b) = blocks.last_mut() {
            if let Some(r) = t.strip_prefix("- technique:") {
                b.technique = !r.trim().is_empty() || b.technique;
            } else if let Some(r) = t.strip_prefix("- scope:") {
                b.scope = !r.trim().is_empty() || b.scope;
            } else if let Some(r) = t.strip_prefix("- result:") {
                b.result = Some((n, r.trim().to_string()));
                results.push_str(r);
                results.push('\n');
            }
        }
    }
    for b in &blocks {
        let n = b.header_line;
        if !b.technique {
            c.err(
                S,
                a,
                "",
                format!(
                    "{a} line {n}: block is missing a '- technique:' line saying what was tried"
                ),
            );
        }
        if !b.scope {
            c.err(S, a, "", format!("{a} line {n}: block is missing a '- scope:' line saying which files or symbols were covered"));
        }
        match &b.result {
            None => c.err(S, a, "", format!("{a} line {n}: block is missing a '- result:' line: write 'found: <id>', 'clean' or 'inconclusive: <what is needed>'")),
            Some((rn, r)) => {
                let l = r.to_lowercase();
                if !["found", "clean", "inconclusive"].iter().any(|w| l.starts_with(w)) {
                    c.err(S, a, "", format!("{a} line {rn}: '- result:' must start with 'found', 'clean' or 'inconclusive', found '{}'", crate::findings::clip(r, 40)));
                }
            }
        }
    }
    // Every scope class has a block.
    let classes: Vec<String> = std::fs::read_to_string(c.path("scope.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| {
            v.get("classes").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default();
    for cl in classes {
        if !blocks.iter().any(|b| b.class == cl) {
            c.err(S, a, "", format!("no attempts.md block for class {cl}: log what was searched even when nothing was found, e.g. '## [{cl}] <area> - <timestamp>' with '- technique:', '- scope:' and '- result: clean'"));
        }
    }
    for id in ids {
        if !results.contains(&id) {
            c.warn(S, a, &id, format!("{a}: no '- result:' line mentions {id}: add 'found: {id}' to the block that found it"));
        }
    }
}

/// Optional `hits-<class>.txt` lists: one `path:line -> outcome` per line.
fn hit_lists(c: &mut Ctx) {
    const S: &str = "hunt";
    let mut names: Vec<String> = std::fs::read_dir(&c.run)
        .map(|d| {
            d.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with("hits-") && n.ends_with(".txt"))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    let at = Regex::new(r"^(\S+?):(\d+)(?:[-,]\d+)*(?::|\s|$)").expect("regex");
    for name in names {
        let Ok(b) = std::fs::read(c.path(&name)) else {
            continue;
        };
        let text = String::from_utf8_lossy(&b).into_owned();
        let mut bad = 0usize;
        for (i, raw) in text.lines().enumerate() {
            let n = i + 1;
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let mut issues: Vec<String> = Vec::new();
            match at.captures(t) {
                None => {
                    issues.push("must start with path:line, for example app/db.py:42".to_string())
                }
                Some(m) => {
                    let (path, line) = (m[1].to_string(), m[2].parse::<usize>().unwrap_or(0));
                    match c.target_file(&path) {
                        None => {
                            issues.push(format!("path '{path}' does not exist under the target"))
                        }
                        Some(text) => {
                            let count = text.lines().count();
                            if line == 0 || line > count {
                                issues.push(format!(
                                    "line {line} is outside '{path}', which has {count} line(s)"
                                ));
                            }
                        }
                    }
                }
            }
            let outcome = t.split_once(" -> ").map(|(_, o)| o.trim()).unwrap_or("");
            if outcome.is_empty() {
                issues.push("no outcome: add \"-> SH-...\", \"-> guarded: file:line\", \"-> not reachable: why\", \"-> other class: <class>\" or \"-> unsure: what is missing\"".to_string());
            }
            if issues.is_empty() {
                continue;
            }
            bad += 1;
            if bad <= 10 {
                c.warn(
                    S,
                    &name,
                    "",
                    format!("{name} line {n}: {}", issues.join("; ")),
                );
            }
        }
        if bad > 10 {
            c.warn(
                S,
                &name,
                "",
                format!("{name}: and {} more line(s) with problems", bad - 10),
            );
        }
    }
}

// ---------------------------------------------------------------- chain

fn candidate_ids(c: &mut Ctx) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(t) = std::fs::read_to_string(c.path("findings.jsonl")) {
        for line in t.lines() {
            if let Ok(x) = serde_json::from_str::<Value>(line.trim()) {
                if let Some(id) = x.get("id").and_then(Value::as_str) {
                    v.push(id.to_string());
                }
            }
        }
    }
    v
}

/// The ids in findings.jsonl that carry a `scanner` object (imported ones).
fn scanner_ids(c: &Ctx) -> HashSet<String> {
    let mut out = HashSet::new();
    if let Ok(t) = std::fs::read_to_string(c.path("findings.jsonl")) {
        for line in t.lines() {
            if let Ok(x) = serde_json::from_str::<Value>(line.trim()) {
                if x.get("scanner").map(Value::is_object).unwrap_or(false) {
                    if let Some(id) = x.get("id").and_then(Value::as_str) {
                        out.insert(id.to_string());
                    }
                }
            }
        }
    }
    out
}

fn chain(c: &mut Ctx) {
    const S: &str = "chain";
    let f = "chains.md";
    let Some(text) = c.read_run(
        S,
        f,
        "sh-chainer always writes it; if there are no chains, write a sentence saying so",
    ) else {
        return;
    };
    let known: HashSet<String> = candidate_ids(c).into_iter().collect();
    let re = Regex::new(r"SH-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]{3,}").expect("regex");
    let mut done = BTreeSet::new();
    for m in re.find_iter(&text) {
        let id = m.as_str();
        if !known.contains(id) && done.insert(id.to_string()) {
            c.err(S, f, id, format!("{f}: mentions {id}, which is not in findings.jsonl: use only ids that exist, or remove it from the chain"));
        }
    }
}

// ---------------------------------------------------------------- verify

fn verify(c: &mut Ctx) {
    const S: &str = "verify";
    let f = "verified.jsonl";
    let Some(rows) = read_jsonl(
        c,
        S,
        f,
        true,
        "sh-verifier writes it: every candidate from findings.jsonl re-emitted with a verdict",
    ) else {
        return;
    };
    let mut seen = HashSet::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    // id -> status, for the "duplicate of <id>" check (first record wins).
    let mut status_of: HashMap<String, String> = HashMap::new();
    for (_, v) in &rows {
        if let Some(id) = v.get("id").and_then(Value::as_str) {
            status_of.entry(id.to_uppercase()).or_insert_with(|| {
                v.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            });
        }
    }
    let imported = scanner_ids(c);
    let dup_re =
        Regex::new(r"(?i)^duplicate of (SH-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]{3,})").expect("regex");
    for (n, v) in &rows {
        let Some(id) = check_finding(c, S, f, *n, v, VERIFY_STATUSES, &mut seen, false) else {
            continue;
        };
        ids.insert(id.clone());
        let who = format!("{f} line {n} ({id})");
        let status = v.get("status").and_then(Value::as_str).unwrap_or("");
        let ver = v.get("verification");
        let rationale = ver.and_then(|x| x.get("rationale"));
        if nonempty_str(ver.and_then(|x| x.get("verdict"))).is_none() {
            c.err(S, f, &id, format!("{who}: missing 'verification.verdict': add \"verification\": {{\"verdict\": \"confirmed\" (or \"refuted\" or \"inconclusive\"), \"rationale\": \"...\"}}"));
        }
        if nonempty_str(rationale).is_none() {
            c.err(S, f, &id, format!("{who}: missing 'verification.rationale': say which guard is missing or present and why the verdict holds"));
        }
        if status == "false-positive" {
            if let Some(r) = nonempty_str(rationale) {
                if r.trim().to_lowercase().starts_with("duplicate of sh-") {
                    match dup_re.captures(r.trim()) {
                        None => c.err(S, f, &id, format!("{who}: 'verification.rationale' says \"duplicate of SH-...\" but no valid finding id follows: write \"duplicate of <id>\" with the id of the record you kept, for example \"duplicate of SH-SQLI-001\"")),
                        Some(m) => {
                            let target = m[1].to_uppercase();
                            match status_of.get(&target).map(String::as_str) {
                                None => c.err(S, f, &id, format!("{who}: rationale says \"duplicate of {target}\" but {target} is not in {f}: name the id of the record you kept as the finding")),
                                Some("false-positive") => c.err(S, f, &id, format!("{who}: rationale says \"duplicate of {target}\" but {target} is itself false-positive (a chain of duplicates): name the record that stays as the finding")),
                                Some(_) => {}
                            }
                        }
                    }
                } else if !c.path_line_re.is_match(r) {
                    c.err(S, f, &id, format!("{who}: a false-positive must name the guard that refutes it with its file:line (for example app/auth.py:42) in 'verification.rationale'"));
                }
            }
        } else if status == "verified" || status == "needs-runtime" {
            let empty_flow = !matches!(v.get("data_flow"), Some(Value::Array(a)) if !a.is_empty());
            if empty_flow
                && (imported.contains(&id)
                    || v.get("scanner").map(Value::is_object).unwrap_or(false))
            {
                c.warn(S, f, &id, format!("{who}: field 'data_flow' is missing or empty on a finding imported from a scanner: the verifier must write the trace, each hop from source to sink as {{\"file\", \"line\", \"note\"}}"));
            }
            let cv = v.get("cvss");
            let info = v.get("severity").and_then(Value::as_str) == Some("info");
            match cv {
                None | Some(Value::Null) if info => {}
                Some(Value::Object(o)) => {
                    let score = o.get("score").and_then(Value::as_f64);
                    let score_ok = score.map(|s| (0.0..=10.0).contains(&s)).unwrap_or(false);
                    if !score_ok {
                        c.err(S, f, &id, format!("{who}: 'cvss.score' must be a number from 0 to 10 (for example 8.6), found {}", show(o.get("score"))));
                    }
                    let vector = o.get("vector").and_then(Value::as_str);
                    match vector {
                        Some(vs) if vs.starts_with("CVSS:3") => match crate::cvss::score(vs) {
                            Err(e) => c.err(S, f, &id, format!("{who}: 'cvss.vector' is not a valid base vector: {e}; run: indra review cvss '{}'", vs.trim())),
                            Ok(calc) => {
                                if let (true, Some(given)) = (score_ok, score) {
                                    if (given - calc.score).abs() > 0.05 {
                                        c.err(S, f, &id, format!("{who}: cvss.score {given} does not match the vector, which computes to {:.1}: set \"score\" to {:.1}", calc.score, calc.score));
                                    }
                                }
                                // The pipeline's rule: the final severity follows the score.
                                let band = match crate::cvss::severity(calc.score) {
                                    "none" => "info",
                                    b => b,
                                };
                                if let Some(sev) = v.get("severity").and_then(Value::as_str) {
                                    if SEVERITIES.contains(&sev) && sev != band {
                                        c.warn(S, f, &id, format!("{who}: severity \"{sev}\" but the CVSS score {:.1} is in the \"{band}\" band: the final severity follows the score", calc.score));
                                    }
                                }
                            }
                        },
                        _ => c.err(S, f, &id, format!("{who}: 'cvss.vector' must be a string starting with CVSS:3, for example CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N, found {}", show(o.get("vector")))),
                    }
                }
                _ => c.err(S, f, &id, format!("{who}: missing 'cvss': add \"cvss\": {{\"score\": <number>, \"vector\": \"CVSS:3.1/...\"}}; look the vector and score up in references/severity-rubric.md")),
            }
            match v.get("poc").and_then(Value::as_str) {
                Some(p) if p.trim().chars().count() >= 40 => {}
                Some(p) => c.err(S, f, &id, format!("{who}: 'poc' has {} character(s), at least 40 are required: give concrete reproduction steps or a runnable request", p.trim().chars().count())),
                None => c.err(S, f, &id, format!("{who}: missing 'poc': add \"poc\": \"<reproduction steps or a curl command, at least 40 characters>\"")),
            }
            if nonempty_str(v.get("payload")).is_none() {
                c.warn(S, f, &id, format!("{who}: 'payload' is missing or empty: add the concrete string that triggers the flaw"));
            }
            if nonempty_str(v.get("mitigation")).is_none() {
                c.err(S, f, &id, format!("{who}: missing 'mitigation': add a code-level fix, for example \"use a bound parameter in db.execute\""));
            }
            if nonempty_str(v.get("entry_point")).is_none() {
                c.err(S, f, &id, format!("{who}: missing 'entry_point': add where an attacker gets in, for example \"GET /user\""));
            }
            match v.get("reachability").and_then(Value::as_str) {
                Some(s) if REACHABILITY.contains(&s) => {}
                _ => c.err(
                    S,
                    f,
                    &id,
                    format!(
                        "{who}: 'reachability' must be one of {}, found {}",
                        REACHABILITY.join(", "),
                        show(v.get("reachability"))
                    ),
                ),
            }
        }
    }
    // Two live records citing the same code are one finding reported twice.
    let live: Vec<(String, String, i64)> = rows
        .iter()
        .filter(|(_, v)| {
            matches!(
                v.get("status").and_then(Value::as_str),
                Some("verified" | "needs-runtime")
            )
        })
        .filter_map(|(_, v)| {
            let id = v.get("id").and_then(Value::as_str)?;
            let file = v.get("file").and_then(Value::as_str)?;
            let line = v.get("line").and_then(Value::as_i64)?;
            let file = file.trim().replace('\\', "/");
            Some((
                id.to_string(),
                file.trim_start_matches("./").to_string(),
                line,
            ))
        })
        .collect();
    for (i, (a, fa, la)) in live.iter().enumerate() {
        for (b, fb, lb) in &live[i + 1..] {
            if fa == fb && (la - lb).abs() <= 3 && a != b {
                c.warn(S, f, b, format!("{a} and {b} cite the same place ({fa}:{la}): if they are one root cause, keep one as the finding and mark the other false-positive with a rationale that starts \"duplicate of {a}\"; if they are different issues, leave both"));
            }
        }
    }
    let cands: BTreeSet<String> = candidate_ids(c).into_iter().collect();
    for id in cands.difference(&ids) {
        c.err(S, f, id, format!("candidate {id} was not carried into verified.jsonl: every candidate is re-emitted with a verdict"));
    }
    for id in ids.difference(&cands) {
        c.err(S, f, id, format!("{f}: {id} is not a candidate in findings.jsonl: the verifier may not invent findings; remove it or add it to findings.jsonl first"));
    }
}

// ---------------------------------------------------------------- report

/// A false-positive must not be listed as a finding: flag its id when it is
/// named under a heading containing "Findings" or "Details" (or below one).
fn readme_false_positives(
    c: &mut Ctx,
    stage: &'static str,
    readme: &str,
    text: &str,
    status: &[(String, String)],
) {
    let fp: HashSet<&str> = status
        .iter()
        .filter(|(_, s)| s == "false-positive")
        .map(|(i, _)| i.as_str())
        .collect();
    if fp.is_empty() {
        return;
    }
    let id_re = Regex::new(r"SH-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]{3,}").expect("regex");
    // (level, heading text, counts as a findings section)
    let mut stack: Vec<(usize, String, bool)> = Vec::new();
    let mut done: HashSet<String> = HashSet::new();
    let mut in_fence = false;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("```") || t.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let level = t.chars().take_while(|ch| *ch == '#').count();
        if (1..=6).contains(&level) && t[level..].starts_with(' ') {
            let h = t[level..].trim().to_string();
            while stack.last().map(|(l, _, _)| *l >= level).unwrap_or(false) {
                stack.pop();
            }
            let low = h.to_lowercase();
            let listing = low.contains("findings") || low.contains("details");
            stack.push((level, h, listing));
        }
        // The nearest heading that says what the section is decides; a
        // false-positive or dismissed section below Findings is fine.
        let mut scope: Option<&str> = None;
        for (_, h, listing) in stack.iter().rev() {
            let low = h.to_lowercase();
            if low.contains("false positive")
                || low.contains("false-positive")
                || low.contains("dismissed")
                || low.contains("rejected")
            {
                break;
            }
            if *listing {
                scope = Some(h.as_str());
                break;
            }
        }
        let Some(h) = scope else { continue };
        for m in id_re.find_iter(t) {
            let id = m.as_str();
            if fp.contains(id) && done.insert(id.to_string()) {
                c.warn(stage, readme, id, format!("{readme} line {}: lists {id} under '{h}', but verified.jsonl marks it false-positive: remove it from the findings (a false positive does not belong under a Findings or Details heading)", i + 1));
            }
        }
    }
}

fn report(c: &mut Ctx) {
    const S: &str = "report";
    // id -> status from verified.jsonl
    let mut status: Vec<(String, String)> = Vec::new();
    let mut have_verified = false;
    if let Ok(t) = std::fs::read_to_string(c.path("verified.jsonl")) {
        have_verified = true;
        for line in t.lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                if let (Some(i), Some(s)) = (
                    v.get("id").and_then(Value::as_str),
                    v.get("status").and_then(Value::as_str),
                ) {
                    status.push((i.to_string(), s.to_string()));
                }
            }
        }
    }
    let readme = "reports/README.md";
    if let Some(t) = c.read_run(S, readme, "sh-reporter writes the human-readable report") {
        if have_verified {
            readme_false_positives(c, S, readme, &t, &status);
            for (id, s) in &status {
                if (s == "verified" || s == "needs-runtime") && !t.contains(id.as_str()) {
                    c.err(S, readme, id, format!("{readme} does not mention {id} (status {s}): add a section for it with its severity, file:line and mitigation"));
                }
            }
        } else {
            c.warn(S, readme, "", format!("{readme}: cannot check that every verified finding is listed because verified.jsonl is missing"));
        }
    }
    let fj = "reports/findings.json";
    if let Some(v) = c.read_json(
        S,
        fj,
        "sh-reporter writes the findings as one JSON document",
    ) {
        let arr = match &v {
            Value::Array(a) => Some(a.clone()),
            Value::Object(o) => o.get("findings").and_then(Value::as_array).cloned(),
            _ => None,
        };
        for x in arr.unwrap_or_default() {
            if let Some(id) = x.get("id").and_then(Value::as_str) {
                if status.iter().any(|(i, s)| i == id && s == "false-positive") {
                    c.warn(S, fj, id, format!("{fj}: lists {id}, which verified.jsonl marks false-positive: remove it from the report"));
                }
            }
        }
    }
    let sarif = "reports/results.sarif";
    if let Some(v) = c.read_json(
        S,
        sarif,
        "sh-reporter writes SARIF 2.1.0 (see references/sarif-mapping.md)",
    ) {
        if v.get("version").and_then(Value::as_str) != Some("2.1.0") {
            c.err(
                S,
                sarif,
                "",
                format!(
                    "{sarif}: field 'version' must be the string \"2.1.0\", found {}",
                    show(v.get("version"))
                ),
            );
        }
        if !v.get("runs").map(Value::is_array).unwrap_or(false) {
            c.err(S, sarif, "", format!("{sarif}: field 'runs' must be an array: copy the skeleton from references/sarif-template.json"));
        }
    }
    let html = "reports/report.html";
    match std::fs::read(c.path(html)) {
        Ok(b) if !b.iter().all(u8::is_ascii_whitespace) => {}
        Ok(_) => c.err(
            S,
            html,
            "",
            format!("{html} is empty: render the report as HTML"),
        ),
        Err(_) => c.err(
            S,
            html,
            "",
            format!("{html} is missing: render the report as HTML"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    struct Tmp(PathBuf);
    impl Tmp {
        fn new() -> Tmp {
            let p = std::env::temp_dir().join(format!(
                "indra-rc-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
        fn run(&self) -> PathBuf {
            self.0.join(".security-harness").join("run-1")
        }
        fn w(&self, rel: &str, text: &str) {
            let p = self.run().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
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

    fn verified(status: &str) -> Value {
        let mut v = finding(status);
        v["verification"] = json!({"verdict": "confirmed", "rationale": "No guard between app/server.py:6 and app/server.py:7."});
        v["cvss"] = json!({"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"});
        v["poc"] = json!(
            "curl 'http://localhost:5000/user?name=x%27%20OR%20%271%27=%271' returns every row"
        );
        v["entry_point"] = json!("GET /user");
        v["reachability"] = json!("unauthenticated");
        v
    }

    fn jl(v: &[Value]) -> String {
        v.iter().map(|x| x.to_string() + "\n").collect()
    }

    /// A complete, valid run.
    fn good() -> Tmp {
        let t = Tmp::new();
        std::fs::create_dir_all(t.0.join("app")).unwrap();
        std::fs::write(t.0.join("app/server.py"), SRC).unwrap();
        t.w(
            "scope.json",
            &json!({"target": t.0.display().to_string(), "run_id": "run-1", "classes": ["sqli"]})
                .to_string(),
        );
        t.w("capabilities.json", r#"{"indra": true}"#);
        t.w(
            "recon.md",
            &"The app is one small Flask file with a user route that queries a database directly. "
                .repeat(3),
        );
        t.w(
            "codebase-map.json",
            &json!({"stack": {"languages": ["python"]},
              "entry_points": [{"kind": "http-route", "file": "app/server.py", "line": 4, "auth_required": false}],
              "dangerous_sinks": [{"class": "sqli", "file": "app/server.py", "line": 7}]})
            .to_string(),
        );
        t.w(
            "threat-model.json",
            &json!({"target": "x", "mode": "code", "summary": "s", "actors": [], "assets": [], "elements": [],
              "flows": [], "boundaries": [], "threats": [], "hunt_plan": []})
            .to_string(),
        );
        t.w("focus-sqli.md", "# focus\nCheck the user route.\n");
        t.w("findings.jsonl", &jl(&[finding("candidate")]));
        t.w("attempts.md", "## [sqli] app/server.py - run-1 seq 1\n- technique: read the file\n- scope: app/server.py\n- result: found: SH-SQLI-001\n- notes: none\n");
        t.w(
            "chains.md",
            "# Chains\n\nNo chains: SH-SQLI-001 stands alone.\n",
        );
        t.w("verified.jsonl", &jl(&[verified("verified")]));
        t.w(
            "reports/README.md",
            "# Report\n\nSH-SQLI-001 high app/server.py:7\n",
        );
        t.w(
            "reports/findings.json",
            &json!([{"id": "SH-SQLI-001"}]).to_string(),
        );
        t.w("reports/results.sarif", r#"{"version":"2.1.0","runs":[]}"#);
        t.w("reports/report.html", "<h1>Report</h1>");
        t
    }

    fn msgs(t: &Tmp, st: Stage) -> Vec<String> {
        check_run(&t.run(), st, None)
            .unwrap()
            .problems
            .iter()
            .map(|p| format!("{}: {}", p.severity, p.message))
            .collect()
    }

    fn has(m: &[String], needle: &str) -> bool {
        m.iter().any(|x| x.contains(needle))
    }

    #[test]
    fn a_complete_run_passes_every_stage() {
        let t = good();
        let r = check_run(&t.run(), Stage::All, None).unwrap();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert!(r.not_run.is_empty());
    }

    #[test]
    fn stages_without_files_are_not_run_yet_unless_named() {
        let t = Tmp::new();
        t.w(
            "scope.json",
            r#"{"target":"/nope","run_id":"r","classes":["sqli"]}"#,
        );
        let r = check_run(&t.run(), Stage::All, Some(&t.0)).unwrap();
        assert_eq!(
            r.not_run,
            vec!["recon", "threat", "hunt", "chain", "verify", "report"]
        );
        let m = msgs(&t, Stage::Verify);
        assert!(has(&m, "verified.jsonl is missing"), "{m:?}");
    }

    #[test]
    fn setup_checks() {
        let t = good();
        t.w("scope.json", r#"{"target": 3, "classes": ["nope"]}"#);
        t.w("capabilities.json", "[1]");
        let m = msgs(&t, Stage::Setup);
        assert!(has(&m, "'target' must be a non-empty string"), "{m:?}");
        assert!(has(&m, "'run_id'"));
        assert!(has(&m, "classes[0]"));
        assert!(has(&m, "capabilities.json must be a JSON object"));
        t.w(
            "scope.json",
            r#"{"target": "x", "run_id": "r", "classes": []}"#,
        );
        let m = msgs(&t, Stage::Setup);
        assert!(m
            .iter()
            .any(|x| x.starts_with("warning") && x.contains("'classes' is empty")));
        t.w("scope.json", "{not json");
        assert!(has(&msgs(&t, Stage::Setup), "not valid JSON"));
    }

    #[test]
    fn recon_checks() {
        let t = good();
        t.w("recon.md", "too short");
        t.w(
            "codebase-map.json",
            &json!({"entry_points": [{"file": "app/missing.py", "line": 1, "auth_required": "no"},
                                     {"kind": "cli", "file": "app/server.py", "line": 99, "auth_required": true}],
                    "dangerous_sinks": [{"class": "zzz", "file": "app/server.py", "line": 1}]})
            .to_string(),
        );
        let m = msgs(&t, Stage::Recon);
        assert!(has(&m, "recon.md has 2 word(s)"), "{m:?}");
        assert!(has(&m, "field 'stack' must be an object"));
        assert!(has(&m, "entry_points[0]: field 'kind'"));
        assert!(has(&m, "entry_points[0]: field 'auth_required'"));
        assert!(has(&m, "file 'app/missing.py' does not exist"));
        assert!(has(&m, "line 99 is past the end of 'app/server.py'"));
        assert!(has(&m, "dangerous_sinks[0]: field 'class'"));
        t.w(
            "codebase-map.json",
            r#"{"stack":{},"entry_points":[],"dangerous_sinks":[]}"#,
        );
        let m = msgs(&t, Stage::Recon);
        assert!(m
            .iter()
            .any(|x| x.starts_with("warning") && x.contains("'entry_points' is empty")));
        t.w("codebase-map.json", r#"{"stack":{}}"#);
        let m = msgs(&t, Stage::Recon);
        assert!(has(&m, "'entry_points' is missing") && has(&m, "'dangerous_sinks' is missing"));
    }

    #[test]
    fn threat_checks() {
        let t = good();
        t.w(
            "threat-model.json",
            r#"{"actors": "x", "trust_boundaries": []}"#,
        );
        t.w("focus-xss.md", "  \n");
        let m = msgs(&t, Stage::Threat);
        assert!(has(&m, "field 'actors' must be an array"), "{m:?}");
        assert!(has(&m, "required field 'boundaries' is missing"));
        assert!(has(&m, "field 'summary' must be a non-empty string"));
        assert!(has(&m, "focus-xss.md is empty"));
    }

    #[test]
    fn hunt_field_errors() {
        let t = good();
        let mut bad = finding("verified");
        bad["id"] = json!("sh-sqli-1");
        bad["class"] = json!("zzz");
        bad["severity"] = json!("scary");
        bad["confidence"] = json!(101);
        bad["why_it_matters"] = json!("too short");
        bad["evidence"] = json!("");
        bad["data_flow"] = json!([]);
        bad["file"] = json!("app/nope.py");
        t.w("findings.jsonl", &(jl(&[bad]) + "{broken\n\n[1]\n"));
        let m = msgs(&t, Stage::Hunt);
        for needle in [
            "id 'sh-sqli-1' is not valid",
            "field 'class' must be one of",
            "field 'severity' must be one of",
            "field 'status' must be 'candidate'",
            "field 'confidence' must be an integer from 0 to 100",
            "'why_it_matters' must be a sentence of at least 8 words",
            "field 'evidence' must be a non-empty string",
            "file 'app/nope.py' does not exist",
            "findings.jsonl line 2: not valid JSON",
            "findings.jsonl line 4: must be one JSON object",
        ] {
            assert!(has(&m, needle), "missing {needle}: {m:?}");
        }
        assert!(m
            .iter()
            .any(|x| x.starts_with("warning") && x.contains("'data_flow' is missing or empty")));
        // an empty findings file with attempts is a clean review
        t.w("findings.jsonl", "");
        t.w(
            "attempts.md",
            "## [sqli] app/server.py - t\n- technique: read\n- scope: app\n- result: clean\n",
        );
        assert!(msgs(&t, Stage::Hunt).is_empty());
        // and a missing one too
        std::fs::remove_file(t.run().join("findings.jsonl")).unwrap();
        assert!(msgs(&t, Stage::Hunt).is_empty());
    }

    #[test]
    fn duplicate_ids_and_line_past_end() {
        let t = good();
        let mut f2 = finding("candidate");
        f2["line"] = json!(500);
        t.w("findings.jsonl", &jl(&[finding("candidate"), f2]));
        let m = msgs(&t, Stage::Hunt);
        assert!(has(&m, "appears more than once"), "{m:?}");
        assert!(has(&m, "line 500 is past the end"));
    }

    #[test]
    fn grounding_accepts_real_code_in_every_shape() {
        let file = "def f():\n    rows = db.execute(\"SELECT 1\" + name)\n    return rows\n";
        // indented
        assert!(grounded("    rows = db.execute(\"SELECT 1\" + name)", file));
        // line-number prefixes
        assert!(grounded("2: rows = db.execute(\"SELECT 1\" + name)", file));
        assert!(grounded(
            "  2 |     rows = db.execute(\"SELECT 1\" + name)",
            file
        ));
        // markers and a fence
        assert!(grounded(
            "```python\n> rows = db.execute(\"SELECT 1\" + name)\n```",
            file
        ));
        // file:line anchor
        assert!(grounded(
            "app/db.py:2: rows = db.execute(\"SELECT 1\" + name)",
            file
        ));
        // the verifier's trailing note
        assert!(grounded(
            "rows = db.execute(\"SELECT 1\" + name)  Not checked: runtime",
            file
        ));
        // one good line among prose
        assert!(grounded(
            "The sink:\nrows = db.execute(\"SELECT 1\" + name)\nbad",
            file
        ));
    }

    #[test]
    fn grounding_strips_path_line_prefixes() {
        let file = "def f():\n    rows = db.execute(\"SELECT 1\" + name)\n    return rows\n";
        assert!(grounded(
            "config.py:87 rows = db.execute(\"SELECT 1\" + name)",
            file
        ));
        assert!(grounded(
            "ledgerlite/files.py:53-57 rows = db.execute(\"SELECT 1\" + name)",
            file
        ));
        assert!(grounded(
            "ledgerlite/files.py:53-57: rows = db.execute(\"SELECT 1\" + name)",
            file
        ));
        assert_eq!(quoted_lines("a/b.py:9 return rows", file), vec![3]);
    }

    #[test]
    fn line_must_be_near_the_quoted_code() {
        let t = good();
        let mut far = String::new();
        for i in 0..20 {
            far.push_str(&format!("x{i} = {i}\n"));
        }
        far.push_str("danger = run(user_input_value)\n");
        std::fs::write(t.0.join("app/server.py"), &far).unwrap();
        let mut f = finding("candidate");
        f["evidence"] = json!("app/server.py:21 danger = run(user_input_value)");
        f["line"] = json!(3);
        t.w("findings.jsonl", &jl(&[f.clone()]));
        let m = msgs(&t, Stage::Hunt);
        assert!(has(&m, "line 3 of app/server.py is not the quoted code; the quoted code is at line 21: set \"line\" to 21"), "{m:?}");
        // within 3 lines is accepted
        f["line"] = json!(19);
        t.w("findings.jsonl", &jl(&[f.clone()]));
        assert!(!has(&msgs(&t, Stage::Hunt), "not the quoted code"));
        // past the end: says the file length and where the code is
        f["line"] = json!(87);
        t.w("findings.jsonl", &jl(&[f]));
        let m = msgs(&t, Stage::Hunt);
        assert!(
            has(
                &m,
                "line 87 is past the end of 'app/server.py', which has 21 line(s)"
            ),
            "{m:?}"
        );
        assert!(has(&m, "the quoted code is at line 21: set \"line\" to 21"));
        assert!(!has(&m, "is not the quoted code"));
    }

    #[test]
    fn grounding_rejects_invented_code() {
        let file = "def f():\n    rows = db.execute(\"SELECT 1\" + name)\n";
        assert!(!grounded("cursor.execute(query % user_input)", file));
        assert!(!grounded("", file));
        // too short to count
        assert!(!grounded("name", file));
        assert!(!grounded("```\n```", file));
    }

    #[test]
    fn hunt_reports_invented_evidence() {
        let t = good();
        let mut f = finding("candidate");
        f["evidence"] = json!("cursor.execute(query % user_input)");
        t.w("findings.jsonl", &jl(&[f]));
        let m = msgs(&t, Stage::Hunt);
        assert!(has(&m, "evidence does not quote the file: copy the vulnerable line(s) from app/server.py exactly"), "{m:?}");
    }

    #[test]
    fn attempts_checks() {
        let t = good();
        t.w(
            "attempts.md",
            "## sqli app\n- technique: x\n- scope: y\n- result: clean\n\n## [xss] a - t\n- result: maybe\n",
        );
        let m = msgs(&t, Stage::Hunt);
        assert!(
            has(&m, "block header '## sqli app' does not match"),
            "{m:?}"
        );
        assert!(has(&m, "missing a '- technique:' line"));
        assert!(has(&m, "missing a '- scope:' line"));
        assert!(has(
            &m,
            "'- result:' must start with 'found', 'clean' or 'inconclusive'"
        ));
        assert!(has(&m, "no attempts.md block for class sqli: log what was searched even when nothing was found"));
        t.w(
            "attempts.md",
            "## [sqli] a - t\n- technique: x\n- scope: y\n- result: clean\n",
        );
        let m = msgs(&t, Stage::Hunt);
        assert!(
            m.iter().any(|x| x.starts_with("warning")
                && x.contains("no '- result:' line mentions SH-SQLI-001")),
            "{m:?}"
        );
        std::fs::remove_file(t.run().join("attempts.md")).unwrap();
        assert!(has(&msgs(&t, Stage::Hunt), "attempts.md is missing"));
    }

    #[test]
    fn chain_checks() {
        let t = good();
        t.w(
            "chains.md",
            "CHAIN-001: SH-SQLI-001 then SH-AUTH-009 and SH-AUTH-009\n",
        );
        let m = msgs(&t, Stage::Chain);
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(has(&m, "SH-AUTH-009, which is not in findings.jsonl"));
        std::fs::remove_file(t.run().join("chains.md")).unwrap();
        assert!(has(&msgs(&t, Stage::Chain), "chains.md is missing"));
    }

    #[test]
    fn imported_findings_need_the_flow_at_verify_not_at_hunt() {
        let flow_warn = "field 'data_flow' is missing or empty";
        // without `scanner`: warned at hunt, as before
        let t = good();
        let mut f = finding("candidate");
        f.as_object_mut().unwrap().remove("data_flow");
        t.w("findings.jsonl", &jl(&[f.clone()]));
        assert!(has(&msgs(&t, Stage::Hunt), flow_warn));
        // with `scanner`: no warning at hunt
        f["scanner"] = json!({"tool": "Semgrep", "rule": "r1"});
        t.w("findings.jsonl", &jl(&[f]));
        assert!(
            !has(&msgs(&t, Stage::Hunt), flow_warn),
            "{:?}",
            msgs(&t, Stage::Hunt)
        );
        // verify: a verified record with no flow is warned about
        let mut v = verified("verified");
        v.as_object_mut().unwrap().remove("data_flow");
        t.w("verified.jsonl", &jl(&[v.clone()]));
        let m = msgs(&t, Stage::Verify);
        assert!(
            m.iter().any(
                |x| x.starts_with("warning") && x.contains("the verifier must write the trace")
            ),
            "{m:?}"
        );
        // needs-runtime is warned too; false-positive is not
        v["status"] = json!("needs-runtime");
        t.w("verified.jsonl", &jl(&[v.clone()]));
        assert!(has(
            &msgs(&t, Stage::Verify),
            "the verifier must write the trace"
        ));
        v["status"] = json!("false-positive");
        v["verification"] =
            json!({"verdict": "refuted", "rationale": "Guarded at app/server.py:5."});
        t.w("verified.jsonl", &jl(&[v]));
        assert!(!has(
            &msgs(&t, Stage::Verify),
            "the verifier must write the trace"
        ));
        // a flow written by the verifier clears it
        t.w("verified.jsonl", &jl(&[verified("verified")]));
        assert!(!has(
            &msgs(&t, Stage::Verify),
            "the verifier must write the trace"
        ));
        // a finding without `scanner` is not warned at verify
        let t = good();
        let mut v = verified("verified");
        v.as_object_mut().unwrap().remove("data_flow");
        t.w("verified.jsonl", &jl(&[v]));
        assert!(!has(
            &msgs(&t, Stage::Verify),
            "the verifier must write the trace"
        ));
    }

    #[test]
    fn verify_set_and_field_errors() {
        let t = good();
        let mut other = verified("verified");
        other["id"] = json!("SH-XSS-002");
        t.w("verified.jsonl", &jl(&[other]));
        let m = msgs(&t, Stage::Verify);
        assert!(has(&m, "candidate SH-SQLI-001 was not carried into verified.jsonl: every candidate is re-emitted with a verdict"), "{m:?}");
        assert!(has(&m, "SH-XSS-002 is not a candidate in findings.jsonl"));

        let mut v = verified("verified");
        v.as_object_mut().unwrap().remove("cvss");
        v["poc"] = json!("short");
        v["payload"] = json!("");
        v["mitigation"] = json!("");
        v["entry_point"] = json!("");
        v["reachability"] = json!("maybe");
        v["verification"] = json!({"verdict": "", "rationale": ""});
        t.w("verified.jsonl", &jl(&[v]));
        let m = msgs(&t, Stage::Verify);
        for needle in [
            "missing 'cvss'",
            "'poc' has 5 character(s), at least 40",
            "missing 'mitigation'",
            "missing 'entry_point'",
            "'reachability' must be one of",
            "missing 'verification.verdict'",
            "missing 'verification.rationale'",
        ] {
            assert!(has(&m, needle), "missing {needle}: {m:?}");
        }
        assert!(m
            .iter()
            .any(|x| x.starts_with("warning") && x.contains("'payload'")));

        let mut v = verified("needs-runtime");
        v["cvss"] = json!({"score": 11, "vector": "AV:N"});
        t.w("verified.jsonl", &jl(&[v]));
        let m = msgs(&t, Stage::Verify);
        assert!(has(&m, "'cvss.score' must be a number from 0 to 10"));
        assert!(has(
            &m,
            "'cvss.vector' must be a string starting with CVSS:3"
        ));

        let mut v = verified("candidate");
        v["id"] = json!("SH-SQLI-001");
        t.w("verified.jsonl", &jl(&[v]));
        assert!(has(
            &msgs(&t, Stage::Verify),
            "field 'status' must be 'verified' or 'false-positive' or 'needs-runtime'"
        ));
    }

    #[test]
    fn false_positive_must_cite_a_guard() {
        let t = good();
        let mut v = verified("false-positive");
        v["verification"] = json!({"verdict": "refuted", "rationale": "A guard exists upstream."});
        t.w("verified.jsonl", &jl(&[v.clone()]));
        assert!(
            has(
                &msgs(&t, Stage::Verify),
                "name the guard that refutes it with its file:line"
            ) || has(
                &msgs(&t, Stage::Verify),
                "must name the guard that refutes it with its file:line"
            )
        );
        v["verification"] = json!({"verdict": "refuted", "rationale": "Escaped at app/auth.py:42 before the query."});
        t.w("verified.jsonl", &jl(&[v]));
        assert!(msgs(&t, Stage::Verify).is_empty());
    }

    #[test]
    fn report_checks() {
        let t = good();
        t.w("reports/README.md", "# nothing here\n");
        t.w("reports/findings.json", "{oops");
        t.w("reports/results.sarif", r#"{"version":"2.0","runs":{}}"#);
        t.w("reports/report.html", "  \n");
        let m = msgs(&t, Stage::Report);
        for needle in [
            "reports/README.md does not mention SH-SQLI-001",
            "reports/findings.json is not valid JSON",
            "'version' must be the string \"2.1.0\"",
            "field 'runs' must be an array",
            "reports/report.html is empty",
        ] {
            assert!(has(&m, needle), "missing {needle}: {m:?}");
        }
        std::fs::remove_file(t.run().join("reports/report.html")).unwrap();
        assert!(has(
            &msgs(&t, Stage::Report),
            "reports/report.html is missing"
        ));

        // a false-positive in the report is a warning, and not required in the README
        let t = good();
        let mut v = verified("false-positive");
        v["verification"] = json!({"verdict": "refuted", "rationale": "see app/auth.py:42"});
        t.w("verified.jsonl", &jl(&[v]));
        t.w("reports/README.md", "# none\n");
        let m = msgs(&t, Stage::Report);
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(m[0].starts_with("warning") && m[0].contains("marks false-positive"));
    }

    #[test]
    fn the_cvss_score_must_match_the_vector_and_severity_follows_it() {
        let t = good();
        // Right score and severity: nothing to say.
        let m = msgs(&t, Stage::Verify);
        assert!(!has(&m, "cvss"), "{m:?}");
        // A "nearest row" score: 8.6 is not what this vector computes to.
        let mut v = verified("verified");
        v["cvss"] = json!({"score": 8.6, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"});
        t.w("verified.jsonl", &jl(&[v]));
        let m = msgs(&t, Stage::Verify);
        assert!(has(&m, "cvss.score 8.6 does not match the vector, which computes to 7.5: set \"score\" to 7.5"), "{m:?}");
        // Within the tolerance is fine.
        let mut v = verified("verified");
        v["cvss"] =
            json!({"score": 7.54, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"});
        t.w("verified.jsonl", &jl(&[v]));
        assert!(!has(&msgs(&t, Stage::Verify), "cvss"));
        // Severity that disagrees with the band of the computed score: a warning.
        let mut v = verified("needs-runtime");
        v["severity"] = json!("medium");
        t.w("verified.jsonl", &jl(&[v]));
        let m = msgs(&t, Stage::Verify);
        assert!(
            m.iter().any(|x| x.starts_with("warning")
                && x.contains(
                    "severity \"medium\" but the CVSS score 7.5 is in the \"high\" band"
                )),
            "{m:?}"
        );
        // A vector that does not parse: the problem and the command to run.
        let mut v = verified("verified");
        v["cvss"] = json!({"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N"});
        t.w("verified.jsonl", &jl(&[v]));
        let m = msgs(&t, Stage::Verify);
        assert!(has(&m, "missing base metric(s): A"), "{m:?}");
        assert!(
            has(
                &m,
                "run: indra review cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N'"
            ),
            "{m:?}"
        );
        // A false-positive carries no cvss and is not checked.
        let mut v = verified("false-positive");
        v["verification"] = json!({"verdict": "refuted", "rationale": "see app/auth.py:42"});
        v["cvss"] = json!({"score": 1.0, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"});
        t.w("verified.jsonl", &jl(&[v]));
        assert!(!has(&msgs(&t, Stage::Verify), "does not match"));
    }

    #[test]
    fn info_may_omit_cvss_and_the_error_gives_no_score() {
        let t = good();
        let mut v = verified("verified");
        v.as_object_mut().unwrap().remove("cvss");
        v["severity"] = json!("info");
        t.w("verified.jsonl", &jl(&[v.clone()]));
        assert!(msgs(&t, Stage::Verify).is_empty());
        v["severity"] = json!("low");
        t.w("verified.jsonl", &jl(&[v]));
        let m = msgs(&t, Stage::Verify);
        assert!(has(&m, "missing 'cvss': add \"cvss\": {\"score\": <number>, \"vector\": \"CVSS:3.1/...\"}; look the vector and score up in references/severity-rubric.md"), "{m:?}");
        assert!(!has(&m, "8.6"), "{m:?}");
    }

    fn two_findings(t: &Tmp, line2: i64) -> (Value, Value) {
        let mut a = finding("candidate");
        a["id"] = json!("SH-SQLI-001");
        let mut b = finding("candidate");
        b["id"] = json!("SH-SQLI-002");
        b["line"] = json!(line2);
        t.w("findings.jsonl", &jl(&[a.clone(), b.clone()]));
        t.w(
            "attempts.md",
            "## [sqli] app/server.py - t\n- technique: read\n- scope: app\n- result: found: SH-SQLI-001 SH-SQLI-002\n",
        );
        let mut va = verified("verified");
        va["id"] = json!("SH-SQLI-001");
        let mut vb = verified("verified");
        vb["id"] = json!("SH-SQLI-002");
        vb["line"] = json!(line2);
        (va, vb)
    }

    #[test]
    fn duplicates_are_warned_and_duplicate_of_is_valid() {
        let t = good();
        let (a, b) = two_findings(&t, 8);
        t.w("verified.jsonl", &jl(&[a.clone(), b.clone()]));
        let m = msgs(&t, Stage::Verify);
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0], "warning: SH-SQLI-001 and SH-SQLI-002 cite the same place (app/server.py:7): if they are one root cause, keep one as the finding and mark the other false-positive with a rationale that starts \"duplicate of SH-SQLI-001\"; if they are different issues, leave both");

        // far apart: no warning
        let t2 = good();
        let mut far = String::new();
        for _ in 0..20 {
            far.push_str("x = 1\n");
        }
        std::fs::write(t2.0.join("app/server.py"), format!("{SRC}{far}{SRC}")).unwrap();
        let (a2, mut b2) = two_findings(&t2, 27);
        b2["line"] = json!(27);
        t2.w("verified.jsonl", &jl(&[a2, b2]));
        let m = msgs(&t2, Stage::Verify);
        assert!(!has(&m, "cite the same place"), "{m:?}");

        // a proper duplicate: valid, no guard needed, no warning
        let mut dup = b.clone();
        dup["status"] = json!("false-positive");
        dup["verification"] =
            json!({"verdict": "refuted", "rationale": "Duplicate of sh-sqli-001, same sink."});
        // the rationale id is matched case-insensitively
        t.w("verified.jsonl", &jl(&[a.clone(), dup.clone()]));
        assert!(
            msgs(&t, Stage::Verify).is_empty(),
            "{:?}",
            msgs(&t, Stage::Verify)
        );

        // unknown id
        dup["verification"] =
            json!({"verdict": "refuted", "rationale": "duplicate of SH-SQLI-009"});
        t.w("verified.jsonl", &jl(&[a.clone(), dup.clone()]));
        assert!(has(
            &msgs(&t, Stage::Verify),
            "SH-SQLI-009 is not in verified.jsonl"
        ));

        // a chain of duplicates
        let mut a_fp = a.clone();
        a_fp["status"] = json!("false-positive");
        a_fp["verification"] =
            json!({"verdict": "refuted", "rationale": "guarded at app/auth.py:42"});
        dup["verification"] =
            json!({"verdict": "refuted", "rationale": "duplicate of SH-SQLI-001"});
        t.w("verified.jsonl", &jl(&[a_fp, dup.clone()]));
        assert!(has(&msgs(&t, Stage::Verify), "is itself false-positive"));

        // "duplicate of SH-" with no usable id
        dup["verification"] = json!({"verdict": "refuted", "rationale": "duplicate of SH-"});
        t.w("verified.jsonl", &jl(&[a, dup]));
        assert!(has(&msgs(&t, Stage::Verify), "no valid finding id follows"));
    }

    #[test]
    fn hit_lists_are_optional_and_checked() {
        let t = good();
        assert!(msgs(&t, Stage::Hunt).is_empty());
        let mut text = String::from("# sqli hits\n\napp/server.py:7 -> SH-SQLI-001\napp/server.py:4 -> guarded: app/auth.py:9\n");
        text.push_str("app/nope.py:3 -> not reachable: dead code\n");
        text.push_str("app/server.py:99 -> unsure: runtime\n");
        text.push_str("app/server.py:6\n");
        text.push_str("app/server.py:6 ->   \n");
        text.push_str("no location here -> SH-SQLI-001\n");
        t.w("hits-sqli.txt", &text);
        let m = msgs(&t, Stage::Hunt);
        assert_eq!(m.len(), 5, "{m:?}");
        assert!(m.iter().all(|x| x.starts_with("warning")));
        assert!(has(
            &m,
            "hits-sqli.txt line 5: path 'app/nope.py' does not exist under the target"
        ));
        assert!(has(
            &m,
            "hits-sqli.txt line 6: line 99 is outside 'app/server.py', which has 8 line(s)"
        ));
        assert!(has(&m, "line 7: no outcome: add \"-> SH-...\", \"-> guarded: file:line\", \"-> not reachable: why\", \"-> other class: <class>\" or \"-> unsure: what is missing\""));
        assert!(has(&m, "line 9: must start with path:line"));

        // at most 10 per file, then a count
        let many: String = (0..13).map(|_| "app/server.py:1\n").collect();
        t.w("hits-sqli.txt", &many);
        t.w("hits-xss.txt", "app/server.py:1 -> SH-XSS-001\n");
        let m = msgs(&t, Stage::Hunt);
        assert_eq!(m.len(), 11, "{m:?}");
        assert!(has(&m, "hits-sqli.txt: and 3 more line(s) with problems"));
    }

    #[test]
    fn readme_must_not_list_false_positives_as_findings() {
        let t = good();
        let mut v = verified("false-positive");
        v["verification"] = json!({"verdict": "refuted", "rationale": "see app/auth.py:42"});
        let mut other = verified("verified");
        other["id"] = json!("SH-SQLI-002");
        let mut c = finding("candidate");
        c["id"] = json!("SH-SQLI-002");
        c["line"] = json!(8);
        t.w("findings.jsonl", &jl(&[finding("candidate"), c]));
        other["line"] = json!(40);
        t.w("verified.jsonl", &jl(&[v, other]));
        t.w(
            "reports/findings.json",
            &json!([{"id": "SH-SQLI-002"}]).to_string(),
        );
        // the count line is not checked
        t.w(
            "reports/README.md",
            "# Report\n\n2 findings\n\n## Findings\n\n### SH-SQLI-002 high\n\n### SH-SQLI-001 high\n",
        );
        let m = msgs(&t, Stage::Report);
        assert_eq!(m.len(), 1, "{m:?}");
        assert!(
            m[0].starts_with("warning") && m[0].contains("lists SH-SQLI-001 under 'Findings'"),
            "{m:?}"
        );
        // under a separate section it is fine; Details also counts
        t.w(
            "reports/README.md",
            "# Report\n\n9 findings\n\n## Findings\n\nSH-SQLI-002\n\n## False positives\n\nSH-SQLI-001 guarded\n",
        );
        assert!(msgs(&t, Stage::Report).is_empty());
        t.w(
            "reports/README.md",
            "# Report\n\nSH-SQLI-002\n\n## Finding details\n\nSH-SQLI-001\n",
        );
        assert!(has(
            &msgs(&t, Stage::Report),
            "lists SH-SQLI-001 under 'Finding details'"
        ));
    }

    #[test]
    fn target_resolution_order() {
        let t = good();
        // scope target missing: falls back to --target
        t.w(
            "scope.json",
            r#"{"target":"/definitely/not/here","run_id":"r","classes":["sqli"]}"#,
        );
        assert_eq!(resolve_target(&t.run(), Some(&t.0)), t.0);
        // neither: the grandparent of the run directory
        assert_eq!(
            resolve_target(&t.run(), None),
            t.0.join(".security-harness")
                .join("run-1")
                .parent()
                .unwrap()
                .parent()
                .unwrap()
        );
        // an existing scope target wins
        t.w(
            "scope.json",
            &json!({"target": t.0.display().to_string()}).to_string(),
        );
        assert_eq!(resolve_target(&t.run(), Some(Path::new("/elsewhere"))), t.0);
    }

    #[test]
    fn a_bad_run_dir_is_an_error() {
        assert!(check_run(Path::new("/definitely/not/a/dir"), Stage::All, None).is_err());
    }

    #[test]
    fn class_list_matches_the_schema() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../plugins/indra/references/finding-schema.json");
        let Ok(t) = std::fs::read_to_string(p) else {
            return;
        };
        let v: Value = serde_json::from_str(&t).unwrap();
        let en = |k: &str| -> Vec<String> {
            v["properties"][k]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(en("class"), CLASSES);
        assert_eq!(en("severity"), SEVERITIES);
        assert_eq!(en("reachability"), REACHABILITY);
    }
}
