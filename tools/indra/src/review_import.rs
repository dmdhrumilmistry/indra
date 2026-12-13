//! `indra review import`: turn other scanners' SARIF results into a review run.
//!
//! The run is the same folder the review stages write (`<target>/.security-harness/<run-id>/`),
//! holding candidate findings that `indra review check --stage hunt` accepts, so the verifier
//! stage (the `sh-scanner-triage` skill) can work on a scanner's output the way it works on a
//! hunter's. Nothing here judges a result: every one becomes a `candidate`, and its evidence is
//! read from the target file, not copied from the scanner, so it is grounded.
//!
//! The entry point for other callers (the console) is [`import_sarif`]: SARIF texts and a target in,
//! a serializable [`ImportSummary`] out. SARIF files are untrusted input: they are only parsed,
//! never followed (a location outside the target is skipped, symlinks included).

use clap::Args;
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::LazyLock;

/// Where to get SARIF from the common tools (shown when a file is not SARIF).
const HOW_TO: &str = "get SARIF from your scanner: `semgrep scan --sarif --output out.sarif`, \
`trivy fs --format sarif --output out.sarif .`, `gitleaks detect --report-format sarif --report-path out.sarif`, \
`bandit -r . -f sarif -o out.sarif`, `codeql database analyze <db> --format=sarif-latest --output=out.sarif`";

const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TARGET_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FLOW_STEPS: usize = 50;
const MAX_SKIPPED_EXAMPLES: usize = 50;
const EVIDENCE_LINES: usize = 5;
const EVIDENCE_LINE_CHARS: usize = 400;

#[derive(Args)]
#[command(
    about = "Turn other scanners' SARIF results into a review run the verifier can work on",
    long_about = "Reads SARIF 2.1.0 files (Semgrep, CodeQL, Trivy, Gitleaks, Bandit, Snyk, ...) and writes a review run \
under <target>/.security-harness/<run-id>/ (default id run-<UTC yyyymmdd-hhmmss>) and points `latest` at it: \
scope.json, capabilities.json, import.json, findings.jsonl (one candidate per result, with the evidence read from \
the target file) and attempts.md. Every result becomes a candidate, never a verdict: triage them with the \
sh-scanner-triage skill.\n\n\
A result whose file is missing, outside the target or past the end of the file, that has no line, or that repeats \
the same rule at the same file and line, is skipped and counted. Nothing is sent anywhere; the target is only read \
(plus the new run folder).\n\n\
Get SARIF from the common tools:\n  \
semgrep scan --sarif --output out.sarif\n  \
trivy fs --format sarif --output out.sarif .\n  \
gitleaks detect --report-format sarif --report-path out.sarif\n  \
bandit -r . -f sarif -o out.sarif\n  \
codeql database analyze <db> --format=sarif-latest --output=out.sarif"
)]
pub struct ImportArgs {
    /// SARIF 2.1.0 file(s) to import
    #[arg(required = true, value_name = "FILE")]
    files: Vec<PathBuf>,
    /// The codebase the results are about; the findings' files are relative to it
    #[arg(long)]
    target: PathBuf,
    /// The run id (must start with `run-`; default run-<UTC yyyymmdd-hhmmss>)
    #[arg(long)]
    run_id: Option<String>,
    /// Print the summary as JSON
    #[arg(long)]
    json: bool,
}

/// One SARIF document: a name to show (usually the file name) and its text.
#[derive(Debug, Clone)]
pub struct SarifInput {
    pub name: String,
    pub text: String,
}

/// What was done with one run of one input file.
#[derive(Debug, Clone, Serialize)]
pub struct InputSummary {
    pub file: String,
    pub tool: String,
    pub version: String,
    pub results: usize,
    pub imported: usize,
    /// Reason -> count.
    pub skipped: BTreeMap<String, usize>,
}

/// A skipped result (the first few are listed).
#[derive(Debug, Clone, Serialize)]
pub struct SkippedResult {
    pub file: String,
    pub tool: String,
    pub rule: String,
    pub location: String,
    pub reason: String,
}

/// What an import wrote and what it left out.
#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub run_dir: String,
    pub run_id: String,
    pub target: String,
    pub results: usize,
    pub imported: usize,
    pub skipped: usize,
    pub by_class: BTreeMap<String, usize>,
    pub by_tool: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<String, usize>,
    pub skipped_by_reason: BTreeMap<String, usize>,
    pub inputs: Vec<InputSummary>,
    /// The first skipped results, with the reason (capped).
    pub skipped_examples: Vec<SkippedResult>,
    pub next_step: String,
}

// ---------------------------------------------------------------- the class table

/// The finding class of a CWE id, per the import table; None when the table has no entry.
pub fn class_for_cwe(n: u32) -> Option<&'static str> {
    Some(match n {
        89 => "sqli",
        79 => "xss",
        918 => "ssrf",
        77 | 78 | 94 | 95 | 917 | 1336 => "injection",
        22 | 23 | 73 => "path-traversal",
        502 => "deserialization",
        611 => "xxe",
        601 => "open-redirect",
        352 => "csrf",
        798 | 259 | 321 | 312 | 532 => "secrets",
        327 | 328 | 330 | 338 | 326 | 916 | 295 => "crypto",
        284 | 285 | 639 | 862 | 863 => "access-control",
        287 | 306 | 384 | 613 | 620 => "auth",
        434 => "file-upload",
        362 | 367 => "race-conditions",
        16 | 942 | 1004 | 614 | 732 => "misconfig",
        829 | 494 | 1395 => "ci-cd",
        _ => return None,
    })
}

/// (class, substrings of the rule id or name, whole tokens of it), tried in order.
#[allow(clippy::type_complexity)]
const KEYWORDS: &[(&str, &[&str], &[&str])] = &[
    (
        "sqli",
        &[
            "sql-injection",
            "sql_injection",
            "sqli",
            "tainted-sql",
            "sql-string",
        ],
        &["sql"],
    ),
    (
        "xss",
        &[
            "cross-site-scripting",
            "unescaped-template",
            "render-template-string",
            "reflected-xss",
        ],
        &["xss"],
    ),
    ("ssrf", &["request-forgery"], &["ssrf"]),
    (
        "path-traversal",
        &[
            "path-traversal",
            "path-injection",
            "directory-traversal",
            "zip-slip",
            "tarslip",
        ],
        &[],
    ),
    (
        "deserialization",
        &["deseriali", "pickle", "yaml-load", "unsafe-yaml", "marshal"],
        &[],
    ),
    ("xxe", &["xml-external", "xml-entity"], &["xxe"]),
    (
        "open-redirect",
        &["open-redirect", "unvalidated-redirect", "url-redirect"],
        &["redirect"],
    ),
    ("csrf", &[], &["csrf"]),
    (
        "ci-cd",
        &[
            "github-actions",
            "gitlab-ci",
            "circleci",
            "pull-request-target",
            "workflow-run",
        ],
        &["workflow"],
    ),
    (
        "injection",
        &[
            "command-injection",
            "code-injection",
            "os-command",
            "subprocess",
            "shell-injection",
            "injection",
        ],
        &["eval", "exec", "shell"],
    ),
    (
        "secrets",
        &[
            "hardcoded",
            "hard-coded",
            "secret",
            "password",
            "passwd",
            "credential",
            "api-key",
            "apikey",
            "private-key",
            "access-key",
            "access-token",
            "auth-token",
            "api-token",
            "bearer",
        ],
        &[],
    ),
    (
        "crypto",
        &[
            "weak-hash",
            "insecure-hash",
            "weak-crypto",
            "weak-cipher",
            "insecure-cipher",
            "random",
            "hashlib",
            "hashing",
            "cipher",
            "crypto",
            "encrypt",
        ],
        &["md5", "sha1", "des", "ecb", "ssl", "tls", "hash"],
    ),
    (
        "access-control",
        &[
            "access-control",
            "authorization",
            "authz",
            "missing-auth",
            "permission",
            "privilege",
            "mass-assignment",
            "insecure-direct",
        ],
        &["idor"],
    ),
    (
        "auth",
        &["authentication", "session-fixation"],
        &["jwt", "auth", "login"],
    ),
    ("file-upload", &["upload"], &[]),
    ("race-conditions", &["race-condition"], &["race", "toctou"]),
    (
        "misconfig",
        &["misconfig", "security-header", "bind-all", "exposed-port"],
        &[
            "debug", "cors", "cookie", "hsts", "csp", "samesite", "httponly", "avd",
        ],
    ),
];

/// A class from the keywords in a rule id or name (lower case).
fn keyword_class(text: &str) -> Option<&'static str> {
    let low = text.to_lowercase();
    let tokens: Vec<&str> = low
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    KEYWORDS
        .iter()
        .find(|(_, subs, toks)| {
            subs.iter().any(|s| low.contains(s)) || toks.iter().any(|t| tokens.contains(t))
        })
        .map(|(c, _, _)| *c)
}

/// Scanners that only report known-vulnerable packages.
const DEPENDENCY_TOOLS: &[&str] = &[
    "osv-scanner",
    "grype",
    "dependency-check",
    "dependabot",
    "npm audit",
    "pip-audit",
    "safety",
    "owasp dependency-check",
];

static ADVISORY_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(CVE-\d{4}-\d+|GHSA-[0-9a-z-]+|PYSEC-\d+-\d+|RUSTSEC-\d+-\d+|GO-\d+-\d+|OSV-\d+-\d+|SNYK-[A-Z0-9-]+)$")
        .expect("regex")
});
static CWE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)cwe[-_/ :]*0*(\d+)").expect("regex"));
static OWASP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:external/owasp/|owasp[-_ :]*)?(A\d{1,2}:20\d\d)\s*[-:]?\s*(.*)$")
        .expect("regex")
});
static LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[([^\]]*)\]\(\d+\)").expect("regex"));
static DRIVE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z]:/").expect("regex"));

// ---------------------------------------------------------------- reading SARIF

struct Rule<'a> {
    id: String,
    name: String,
    short: String,
    props: Option<&'a Value>,
    level: Option<String>,
    raw: &'a Value,
}

fn s(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").trim().to_string()
}

/// Text that came from a scanner file and will be printed or written on one line: no control
/// characters, bounded.
fn plain(text: &str, n: usize) -> String {
    let t: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    crate::findings::clip(&t, n)
}

fn rule_of<'a>(run: &'a Value, result: &Value) -> Option<Rule<'a>> {
    let mut all: Vec<&'a Value> = Vec::new();
    if let Some(a) = run.pointer("/tool/driver/rules").and_then(Value::as_array) {
        all.extend(a.iter());
    }
    let driver_count = all.len();
    if let Some(ext) = run.pointer("/tool/extensions").and_then(Value::as_array) {
        for e in ext {
            if let Some(a) = e.get("rules").and_then(Value::as_array) {
                all.extend(a.iter());
            }
        }
    }
    let rule_id = {
        let a = s(result.get("ruleId"));
        if a.is_empty() {
            s(result.pointer("/rule/id"))
        } else {
            a
        }
    };
    let idx = result
        .get("ruleIndex")
        .and_then(Value::as_i64)
        .or_else(|| result.pointer("/rule/index").and_then(Value::as_i64))
        .filter(|i| *i >= 0)
        .map(|i| i as usize);
    let mut found: Option<&'a Value> = None;
    if let Some(i) = idx {
        if i < driver_count {
            let cand = all[i];
            // An index that contradicts the id is not trusted.
            if rule_id.is_empty() || s(cand.get("id")) == rule_id {
                found = Some(cand);
            }
        }
    }
    if found.is_none() && !rule_id.is_empty() {
        found = all.iter().copied().find(|r| s(r.get("id")) == rule_id);
    }
    let raw = found?;
    Some(Rule {
        id: s(raw.get("id")),
        name: s(raw.get("name")),
        short: s(raw.pointer("/shortDescription/text")),
        props: raw.get("properties"),
        level: raw
            .pointer("/defaultConfiguration/level")
            .and_then(Value::as_str)
            .map(str::to_string),
        raw,
    })
}

/// Every string in a tag-like property (a string, a number or an array of them).
fn strings_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(t)) => vec![t.clone()],
        Some(Value::Number(n)) => vec![n.to_string()],
        Some(Value::Array(a)) => a.iter().flat_map(|x| strings_of(Some(x))).collect(),
        _ => Vec::new(),
    }
}

/// The CWE ids and OWASP categories a rule or result gives, in order.
fn taxonomy(rule: Option<&Rule>, result: &Value) -> (Vec<u32>, Vec<String>) {
    let mut texts: Vec<String> = Vec::new();
    let mut cwes: Vec<u32> = Vec::new();
    for props in [rule.and_then(|r| r.props), result.get("properties")]
        .into_iter()
        .flatten()
    {
        texts.extend(strings_of(props.get("tags")));
        for k in ["cwe", "cwes", "CWE"] {
            for t in strings_of(props.get(k)) {
                // A bare number is a CWE id here.
                if t.trim().chars().all(|c| c.is_ascii_digit()) && !t.trim().is_empty() {
                    texts.push(format!("CWE-{}", t.trim()));
                } else {
                    texts.push(t);
                }
            }
        }
        texts.extend(strings_of(props.get("owasp")));
    }
    // Relationships to a CWE taxonomy, and taxa on the result.
    let mut taxa: Vec<&Value> = Vec::new();
    if let Some(r) = rule {
        if let Some(a) = r.raw.get("relationships").and_then(Value::as_array) {
            taxa.extend(a.iter().filter_map(|x| x.get("target")));
        }
    }
    if let Some(a) = result.get("taxa").and_then(Value::as_array) {
        taxa.extend(a.iter());
    }
    for t in taxa {
        if s(t.pointer("/toolComponent/name"))
            .to_lowercase()
            .contains("cwe")
        {
            let id = s(t.get("id"));
            if !id.is_empty() {
                texts.push(format!(
                    "CWE-{}",
                    id.trim_start_matches(|c: char| !c.is_ascii_digit())
                ));
            }
        }
    }
    let mut owasp: Vec<String> = Vec::new();
    for t in &texts {
        for m in CWE_RE.captures_iter(t) {
            if let Ok(n) = m[1].parse::<u32>() {
                if !cwes.contains(&n) {
                    cwes.push(n);
                }
            }
        }
        if let Some(m) = OWASP_RE.captures(t.trim()) {
            // "a3:2021" and "A03:2021" are the same category.
            let (num, year) = m[1].split_once(':').unwrap_or((&m[1], ""));
            let n: u32 = num.trim_start_matches(['A', 'a']).parse().unwrap_or(0);
            let pad = format!("A{:02}:{}", n, year);
            let name = m[2].trim();
            let v = if name.is_empty() {
                pad
            } else {
                format!("{}-{}", pad, name)
            };
            if !owasp.contains(&v) {
                owasp.push(v);
            }
        }
    }
    (cwes, owasp)
}

fn is_dependency(tool: &str, rule_id: &str, rule: Option<&Rule>) -> bool {
    let t = tool.to_lowercase();
    if DEPENDENCY_TOOLS.iter().any(|d| t.contains(d)) {
        return true;
    }
    if ADVISORY_ID.is_match(rule_id) {
        return true;
    }
    rule.and_then(|r| r.props)
        .map(|p| {
            strings_of(p.get("tags")).iter().any(|t| {
                matches!(
                    t.to_lowercase().as_str(),
                    "dependency" | "sca" | "supply-chain"
                )
            })
        })
        .unwrap_or(false)
}

/// The class of a result: dependency scanners, then CWE ids, then keywords, else `other`.
fn classify(tool: &str, rule_id: &str, rule: Option<&Rule>, cwes: &[u32]) -> &'static str {
    if is_dependency(tool, rule_id, rule) {
        return "dependency";
    }
    if let Some(c) = cwes.iter().find_map(|n| class_for_cwe(*n)) {
        return c;
    }
    keyword_class(rule_id)
        .or_else(|| rule.and_then(|r| keyword_class(&r.name)))
        .unwrap_or("other")
}

/// The severity word: `security-severity` by CVSS band, else the level.
fn severity_of(rule: Option<&Rule>, result: &Value) -> &'static str {
    let num = |v: Option<&Value>| -> Option<f64> {
        match v? {
            Value::Number(n) => n.as_f64(),
            Value::String(t) => t.trim().parse().ok(),
            _ => None,
        }
    };
    let sev = num(result.pointer("/properties/security-severity")).or_else(|| {
        num(rule
            .and_then(|r| r.props)
            .and_then(|p| p.get("security-severity")))
    });
    if let Some(n) = sev {
        return if n >= 9.0 {
            "critical"
        } else if n >= 7.0 {
            "high"
        } else if n >= 4.0 {
            "medium"
        } else if n > 0.0 {
            "low"
        } else {
            "info"
        };
    }
    let level = s(result.get("level"));
    let level = if level.is_empty() {
        rule.and_then(|r| r.level.clone()).unwrap_or_default()
    } else {
        level
    };
    match level.as_str() {
        "error" => "high",
        "note" => "low",
        "none" => "info",
        _ => "medium",
    }
}

fn message_of(result: &Value) -> String {
    let t = s(result.pointer("/message/text"));
    let t = if t.is_empty() {
        s(result.pointer("/message/markdown"))
    } else {
        t
    };
    LINK_RE.replace_all(&t, "$1").into_owned()
}

/// The title: the rule's short description (not just a restated rule id), else the message.
fn title_of(rule: Option<&Rule>, message: &str, rule_id: &str) -> String {
    if let Some(r) = rule {
        let short = r.short.trim();
        let bare = short
            .split_once("Finding:")
            .map(|(_, rest)| rest.trim())
            .unwrap_or(short);
        let restated = bare.eq_ignore_ascii_case(rule_id)
            || bare.eq_ignore_ascii_case(&r.id)
            || bare.eq_ignore_ascii_case(&r.name);
        if !short.is_empty() && !restated {
            return crate::findings::clip(short, 120);
        }
    }
    if !message.is_empty() {
        // The first sentence of the message.
        let first = message
            .split_once(". ")
            .map(|(a, _)| a)
            .unwrap_or(message)
            .trim_end_matches('.');
        return crate::findings::clip(first, 120);
    }
    crate::findings::clip(rule_id, 120)
}

fn words(t: &str) -> usize {
    t.split_whitespace().count()
}

// ---------------------------------------------------------------- locating files

/// Why a result was left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Skip {
    NoLocation,
    NoLine,
    OutsideTarget,
    FileMissing,
    FileUnreadable,
    LinePastEnd,
    NoEvidence,
    Suppressed,
    NotAFinding,
    Duplicate,
}

impl Skip {
    fn name(self) -> &'static str {
        match self {
            Skip::NoLocation => "no-location",
            Skip::NoLine => "no-line",
            Skip::OutsideTarget => "outside-target",
            Skip::FileMissing => "file-missing",
            Skip::FileUnreadable => "file-unreadable",
            Skip::LinePastEnd => "line-past-end",
            Skip::NoEvidence => "no-evidence",
            Skip::Suppressed => "suppressed",
            Skip::NotAFinding => "not-a-finding",
            Skip::Duplicate => "duplicate",
        }
    }
}

fn percent_decode(t: &str) -> String {
    let b = t.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            ) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A SARIF uri as a path string with forward slashes: `file://` removed, percent-escapes decoded.
fn uri_path(uri: &str) -> String {
    let mut t = uri.trim().to_string();
    if t.len() >= 7 && t[..7].eq_ignore_ascii_case("file://") {
        t = t[7..].to_string();
        // file://host/path: drop the host (an empty host is the common case).
        if !t.starts_with('/') {
            t = t.find('/').map(|i| t[i..].to_string()).unwrap_or_default();
        }
    }
    let mut t = percent_decode(&t).replace('\\', "/");
    if t.len() >= 3 && t.starts_with('/') && DRIVE_RE.is_match(&t[1..]) {
        t.remove(0);
    }
    t
}

/// Normalise a relative path lexically; None when it climbs out of its root.
fn normalize(rel: &str) -> Option<Vec<String>> {
    let mut stack: Vec<String> = Vec::new();
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            p => stack.push(p.to_string()),
        }
    }
    Some(stack)
}

struct Located {
    /// Path relative to the target, with forward slashes.
    rel: String,
    abs: PathBuf,
}

/// Resolve a location's uri to a file under the target. `base` is the relative
/// folder a `uriBaseId` stands for (an absolute base is ignored: the target is
/// the checkout root).
fn locate(uri: &str, base: Option<&str>, target: &Path) -> Result<Located, Skip> {
    let p = uri_path(uri);
    if p.is_empty() {
        return Err(Skip::NoLocation);
    }
    let absolute = p.starts_with('/') || DRIVE_RE.is_match(&p);
    let (rel_parts, joined): (Vec<String>, PathBuf) = if absolute {
        let abs = PathBuf::from(&p);
        let canon = match abs.canonicalize() {
            Ok(c) => c,
            Err(_) => {
                let lexical_in = abs.starts_with(target);
                return Err(if lexical_in {
                    Skip::FileMissing
                } else {
                    Skip::OutsideTarget
                });
            }
        };
        let rel = canon
            .strip_prefix(target)
            .map_err(|_| Skip::OutsideTarget)?;
        let parts: Vec<String> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(x) => Some(x.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        (parts, canon)
    } else {
        let full = match base {
            Some(b) if !b.is_empty() && !b.starts_with('/') && !DRIVE_RE.is_match(b) => {
                format!("{}/{}", b.trim_end_matches('/'), p)
            }
            _ => p.clone(),
        };
        let parts = normalize(&full).ok_or(Skip::OutsideTarget)?;
        if parts.is_empty() {
            return Err(Skip::NoLocation);
        }
        let mut joined = target.to_path_buf();
        for x in &parts {
            joined.push(x);
        }
        let canon = joined.canonicalize().map_err(|_| Skip::FileMissing)?;
        if !canon.starts_with(target) {
            return Err(Skip::OutsideTarget);
        }
        (parts, canon)
    };
    if !joined.is_file() {
        return Err(Skip::FileMissing);
    }
    Ok(Located {
        rel: rel_parts.join("/"),
        abs: joined,
    })
}

/// The lines of target files, read once.
struct Files {
    cache: HashMap<PathBuf, Option<Vec<String>>>,
}

impl Files {
    fn lines(&mut self, abs: &Path) -> Option<&Vec<String>> {
        self.cache
            .entry(abs.to_path_buf())
            .or_insert_with(|| {
                let ok = std::fs::metadata(abs)
                    .map(|m| m.len() <= MAX_TARGET_FILE_BYTES)
                    .unwrap_or(false);
                if !ok {
                    return None;
                }
                let b = std::fs::read(abs).ok()?;
                Some(
                    String::from_utf8_lossy(&b)
                        .lines()
                        .map(str::to_string)
                        .collect(),
                )
            })
            .as_ref()
    }
}

/// The evidence for a region: its lines (a few at most), widened to a nearby
/// line of 8 or more characters when the region's own lines are all shorter,
/// because the checker quotes only lines that long. None when the file has none.
fn evidence_for(lines: &[String], start: usize, end: usize) -> Option<String> {
    let last = end
        .max(start)
        .min(start + EVIDENCE_LINES - 1)
        .min(lines.len());
    let cut = |l: &String| -> String { l.trim_end().chars().take(EVIDENCE_LINE_CHARS).collect() };
    let mut picked: Vec<String> = lines[start - 1..last].iter().map(cut).collect();
    let long = |l: &str| l.trim().chars().count() >= 8;
    if !picked.iter().any(|l| long(l)) {
        let near = (1..=3usize).find_map(|d| {
            [start.checked_sub(d), Some(start + d)]
                .into_iter()
                .flatten()
                .filter(|n| *n >= 1 && *n <= lines.len())
                .map(|n| cut(&lines[n - 1]))
                .find(|l| long(l))
        })?;
        picked.push(near);
    }
    // Leading and trailing blank lines carry nothing.
    while picked.first().map(|l| l.trim().is_empty()).unwrap_or(false) {
        picked.remove(0);
    }
    while picked.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        picked.pop();
    }
    Some(picked.join("\n"))
}

/// One source line with its secrets masked: the contents of each quoted string
/// literal of 8 or more characters, and each unquoted token of 20 or more
/// characters made of letters, digits and `+/=_-`, become `****`. Returns the
/// new line and the masked values' texts.
fn mask_line(line: &str) -> (String, Vec<String>) {
    let chars: Vec<char> = line.chars().collect();
    let tokc = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-');
    let mut out = String::new();
    let mut hidden: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' || c == '`' {
            // the closing quote, skipping backslash escapes
            let mut j = i + 1;
            let mut close = None;
            while j < chars.len() {
                if chars[j] == '\\' {
                    j += 2;
                    continue;
                }
                if chars[j] == c {
                    close = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(j) = close {
                let inner: String = chars[i + 1..j].iter().collect();
                out.push(c);
                if inner.chars().count() >= 8 {
                    out.push_str("****");
                    hidden.push(inner);
                } else {
                    out.push_str(&inner);
                }
                out.push(c);
                i = j + 1;
                continue;
            }
            out.push(c);
            i += 1;
        } else if tokc(c) {
            let mut j = i;
            while j < chars.len() && tokc(chars[j]) {
                j += 1;
            }
            let tok: String = chars[i..j].iter().collect();
            if j - i >= 20 {
                out.push_str("****");
                hidden.push(tok);
            } else {
                out.push_str(&tok);
            }
            i = j;
        } else {
            out.push(c);
            i += 1;
        }
    }
    (out, hidden)
}

/// What a masked value looked like, without repeating it: `32 characters,
/// mixed case and digits`.
fn describe_value(v: &str) -> String {
    let lower = v.chars().any(|c| c.is_ascii_lowercase());
    let upper = v.chars().any(|c| c.is_ascii_uppercase());
    let digit = v.chars().any(|c| c.is_ascii_digit());
    let other = v.chars().any(|c| !c.is_ascii_alphanumeric());
    let mut parts: Vec<&str> = Vec::new();
    match (lower, upper) {
        (true, true) => parts.push("mixed case"),
        (true, false) => parts.push("lower case"),
        (false, true) => parts.push("upper case"),
        _ => {}
    }
    if digit {
        parts.push("digits");
    }
    if other {
        parts.push("symbols");
    }
    let n = v.chars().count();
    match parts.len() {
        0 => format!("{n} characters"),
        1 => format!("{n} characters, {}", parts[0]),
        _ => format!(
            "{n} characters, {} and {}",
            parts[..parts.len() - 1].join(", "),
            parts[parts.len() - 1]
        ),
    }
}

/// The evidence for a `secrets` result, in the form sh-kb-secrets documents:
/// the cited line(s) with the values masked and described, then the next line
/// of the file (masked too when it holds a secret). The checker needs one real
/// line of 8 or more characters, copied exactly: when the next line is
/// shorter, holds a secret, or there is none, the nearest clean such line is
/// added. None when the file has no such line.
fn secrets_evidence(lines: &[String], rel: &str, start: usize, end: usize) -> Option<String> {
    let last = end
        .max(start)
        .min(start + EVIDENCE_LINES - 1)
        .min(lines.len());
    let cut = |l: &str| -> String { l.trim_end().chars().take(EVIDENCE_LINE_CHARS).collect() };
    let long = |l: &str| l.trim().chars().count() >= 8;
    // A line with its secrets masked and described (a line without one is
    // just cut to length).
    let masked = |l: &str| -> String {
        let (m, hidden) = mask_line(l.trim_end());
        let mut m = cut(&m);
        if let Some(v) = hidden.iter().max_by_key(|v| v.chars().count()) {
            let note = if hidden.len() == 1 {
                format!("value masked; {}", describe_value(v))
            } else {
                format!(
                    "{} values masked; longest {}",
                    hidden.len(),
                    describe_value(v)
                )
            };
            m.push_str(&format!("  ({note})"));
        }
        m
    };
    // A line that is safe to copy exactly: long enough and holding no secret
    // by the same detection.
    let clean = |l: &str| long(l) && mask_line(l.trim_end()).1.is_empty();
    let mut out = vec![format!("{rel}:{start}")];
    for l in &lines[start - 1..last] {
        out.push(masked(l));
    }
    // The next line is shown too, and a secret on it (two on adjacent lines)
    // is masked like the cited one.
    let next = last + 1;
    let mut have_long = false;
    if next <= lines.len() {
        out.push(format!("{rel}:{next}"));
        out.push(masked(&lines[next - 1]));
        have_long = clean(&lines[next - 1]);
    }
    if !have_long {
        let near = (1..=3usize).find_map(|d| {
            [last + 1 + d, start.saturating_sub(d)]
                .into_iter()
                .filter(|n| *n >= 1 && *n <= lines.len() && !(start..=last).contains(n))
                .find(|n| clean(&lines[n - 1]))
        })?;
        out.push(format!("{rel}:{near}"));
        out.push(cut(&lines[near - 1]));
    }
    Some(out.join("\n"))
}

fn first_location(result: &Value) -> Option<&Value> {
    result
        .get("locations")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
}

/// (uri, base id) of a location object (`physicalLocation.artifactLocation`).
fn artifact(loc: &Value) -> (String, String) {
    let a = loc.pointer("/physicalLocation/artifactLocation");
    (
        s(a.and_then(|x| x.get("uri"))),
        s(a.and_then(|x| x.get("uriBaseId"))),
    )
}

fn base_dirs(run: &Value) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some(o) = run.get("originalUriBaseIds").and_then(Value::as_object) {
        for (k, v) in o {
            let u = s(v.get("uri"));
            // Only a relative base means something under the target.
            if !u.is_empty() && !u.contains("://") {
                m.insert(k.clone(), uri_path(&u));
            }
        }
    }
    m
}

fn data_flow(
    result: &Value,
    bases: &HashMap<String, String>,
    target: &Path,
) -> Vec<(String, i64, String)> {
    let steps = result
        .pointer("/codeFlows/0/threadFlows/0/locations")
        .and_then(Value::as_array);
    let mut out = Vec::new();
    for (i, st) in steps.into_iter().flatten().enumerate() {
        if out.len() >= MAX_FLOW_STEPS {
            break;
        }
        let Some(loc) = st.get("location") else {
            continue;
        };
        let (uri, base) = artifact(loc);
        let line = loc
            .pointer("/physicalLocation/region/startLine")
            .and_then(Value::as_i64)
            .filter(|n| *n >= 1);
        let (Some(line), false) = (line, uri.is_empty()) else {
            continue;
        };
        let Ok(l) = locate(&uri, bases.get(&base).map(String::as_str), target) else {
            continue;
        };
        let note = plain(&s(loc.pointer("/message/text")), 200);
        let note = if note.is_empty() {
            format!("step {}", i + 1)
        } else {
            note
        };
        out.push((l.rel, line, note));
    }
    out
}

// ---------------------------------------------------------------- the import

struct Parsed {
    name: String,
    doc: Value,
}

fn parse_inputs(inputs: &[SarifInput]) -> Result<Vec<Parsed>, String> {
    if inputs.is_empty() {
        return Err("no SARIF file given".into());
    }
    let mut out = Vec::new();
    for i in inputs {
        let doc: Value = serde_json::from_str(&i.text).map_err(|e| {
            format!(
                "{}: not SARIF (not valid JSON: {}); {}",
                plain(&i.name, 120),
                e,
                HOW_TO
            )
        })?;
        let runs_ok = doc.get("runs").map(Value::is_array).unwrap_or(false);
        let version = s(doc.get("version"));
        if !runs_ok || (!version.is_empty() && !version.starts_with("2.")) {
            return Err(format!(
                "{}: not SARIF 2.1.0 (it needs \"version\": \"2.1.0\" and a \"runs\" array); {}",
                plain(&i.name, 120),
                HOW_TO
            ));
        }
        out.push(Parsed {
            name: i.name.clone(),
            doc,
        });
    }
    Ok(out)
}

fn strip_verbatim(p: &Path) -> String {
    let t = p.display().to_string();
    t.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(t)
}

fn git_head(target: &Path) -> Option<String> {
    let o = std::process::Command::new("git")
        .arg("-C")
        .arg(target)
        .args(["rev-parse", "HEAD"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !o.status.success() {
        return None;
    }
    let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
    (t.len() >= 7 && t.chars().all(|c| c.is_ascii_hexdigit())).then_some(t)
}

fn valid_run_id(id: &str) -> Result<(), String> {
    let ok = id.starts_with("run-")
        && id.len() <= 80
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "run id '{}' is not valid: it must start with run- (so the console and the checks find it) and hold only letters, digits, '-', '_' and '.', for example run-20260101-120000",
            plain(id, 80)
        ))
    }
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("cannot write {}: {}", path.display(), e))
}

/// Import SARIF documents into a new review run of `target`.
///
/// Reads and parses every input first; nothing is written when one is not SARIF.
/// Returns what was imported and skipped. The run is `<target>/.security-harness/<run_id>/`
/// (default id `run-<UTC yyyymmdd-hhmmss>`, with a `-2`, `-3` suffix when that exists) and
/// `.security-harness/latest` is pointed at it.
pub fn import_sarif(
    inputs: &[SarifInput],
    target: &Path,
    run_id: Option<&str>,
) -> Result<ImportSummary, String> {
    let parsed = parse_inputs(inputs)?;
    let target = target
        .canonicalize()
        .map_err(|e| format!("target {}: {}", target.display(), e))?;
    if !target.is_dir() {
        return Err(format!("target {} is not a folder", target.display()));
    }
    let harness = target.join(".security-harness");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stamp = crate::mem::time::format_unix(now);
    let id = match run_id {
        Some(i) => {
            valid_run_id(i)?;
            if harness.join(i).exists() {
                return Err(format!(
                    "{} already exists: pick another --run-id, or leave it out for a new one",
                    harness.join(i).display()
                ));
            }
            i.to_string()
        }
        None => {
            let base = format!(
                "run-{}{}{}-{}{}{}",
                &stamp[0..4],
                &stamp[5..7],
                &stamp[8..10],
                &stamp[11..13],
                &stamp[14..16],
                &stamp[17..19]
            );
            let mut id = base.clone();
            let mut n = 2;
            while harness.join(&id).exists() {
                id = format!("{base}-{n}");
                n += 1;
            }
            id
        }
    };

    let mut files = Files {
        cache: HashMap::new(),
    };
    let mut findings: Vec<Value> = Vec::new();
    let mut counters: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut seen: HashSet<(String, String, i64)> = HashSet::new();
    let mut by_tool: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut skipped_by_reason: BTreeMap<String, usize> = BTreeMap::new();
    let mut tools_by_class: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut files_by_class: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut ids_by_class: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut summaries: Vec<InputSummary> = Vec::new();
    let mut examples: Vec<SkippedResult> = Vec::new();
    let (mut total, mut imported, mut skipped) = (0usize, 0usize, 0usize);

    for p in &parsed {
        let runs = p.doc.get("runs").and_then(Value::as_array);
        for run in runs.into_iter().flatten() {
            let tool = plain(&s(run.pointer("/tool/driver/name")), 60);
            let tool = if tool.is_empty() {
                "unknown tool".to_string()
            } else {
                tool
            };
            let version = {
                let v = s(run.pointer("/tool/driver/semanticVersion"));
                plain(
                    &if v.is_empty() {
                        s(run.pointer("/tool/driver/version"))
                    } else {
                        v
                    },
                    40,
                )
            };
            let bases = base_dirs(run);
            let mut sum = InputSummary {
                file: plain(&p.name, 200),
                tool: tool.clone(),
                version: version.clone(),
                results: 0,
                imported: 0,
                skipped: BTreeMap::new(),
            };
            let results = run.get("results").and_then(Value::as_array);
            for result in results.into_iter().flatten() {
                sum.results += 1;
                total += 1;
                let rule = rule_of(run, result);
                let rule_id = {
                    let a = s(result.get("ruleId"));
                    if !a.is_empty() {
                        a
                    } else {
                        let b = s(result.pointer("/rule/id"));
                        if b.is_empty() {
                            rule.as_ref().map(|r| r.id.clone()).unwrap_or_default()
                        } else {
                            b
                        }
                    }
                };
                let loc = first_location(result);
                let (uri, base) = loc.map(artifact).unwrap_or_default();
                let outcome = (|| -> Result<Value, Skip> {
                    let kind = s(result.get("kind"));
                    if matches!(kind.as_str(), "pass" | "notApplicable" | "informational") {
                        return Err(Skip::NotAFinding);
                    }
                    if result
                        .get("suppressions")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().any(|x| s(x.get("status")) != "rejected"))
                        .unwrap_or(false)
                    {
                        return Err(Skip::Suppressed);
                    }
                    let loc = loc.ok_or(Skip::NoLocation)?;
                    if uri.is_empty() {
                        return Err(Skip::NoLocation);
                    }
                    let region = loc.pointer("/physicalLocation/region");
                    let start = region
                        .and_then(|r| r.get("startLine"))
                        .and_then(Value::as_i64)
                        .filter(|n| *n >= 1)
                        .ok_or(Skip::NoLine)? as usize;
                    let end = region
                        .and_then(|r| r.get("endLine"))
                        .and_then(Value::as_i64)
                        .filter(|n| *n >= 1)
                        .map(|n| n as usize)
                        .unwrap_or(start);
                    let located = locate(&uri, bases.get(&base).map(String::as_str), &target)?;
                    let lines = files.lines(&located.abs).ok_or(Skip::FileUnreadable)?;
                    if start > lines.len() {
                        return Err(Skip::LinePastEnd);
                    }
                    let (cwes, owasp) = taxonomy(rule.as_ref(), result);
                    let class = classify(&tool, &rule_id, rule.as_ref(), &cwes);
                    let evidence = if class == "secrets" {
                        secrets_evidence(lines, &located.rel, start, end)
                    } else {
                        evidence_for(lines, start, end)
                    }
                    .ok_or(Skip::NoEvidence)?;
                    if !seen.insert((rule_id.clone(), located.rel.clone(), start as i64)) {
                        return Err(Skip::Duplicate);
                    }

                    let message = message_of(result);
                    let mut why = crate::findings::clip(&message, 400);
                    if words(&why) < 8 {
                        why = format!(
                            "{} Reported by {} rule {}, not yet verified by anyone.",
                            why,
                            tool,
                            plain(&rule_id, 80)
                        )
                        .trim()
                        .to_string();
                    }
                    let n = counters.entry(class).or_insert(0);
                    *n += 1;
                    let fid = format!("SH-{}-{:03}", class.to_uppercase(), *n);
                    let mut f = Map::new();
                    f.insert("id".into(), json!(fid));
                    f.insert("class".into(), json!(class));
                    f.insert(
                        "title".into(),
                        json!(title_of(rule.as_ref(), &message, &rule_id)),
                    );
                    f.insert("severity".into(), json!(severity_of(rule.as_ref(), result)));
                    f.insert("file".into(), json!(located.rel));
                    f.insert("line".into(), json!(start));
                    f.insert("evidence".into(), json!(evidence));
                    let flow = data_flow(result, &bases, &target);
                    if !flow.is_empty() {
                        let first = &flow[0];
                        let last = &flow[flow.len() - 1];
                        f.insert(
                            "source".into(),
                            json!(format!("{}:{} - {}", first.0, first.1, first.2)),
                        );
                        f.insert(
                            "sink".into(),
                            json!(format!("{}:{} - {}", last.0, last.1, last.2)),
                        );
                        f.insert(
                            "data_flow".into(),
                            Value::Array(
                                flow.iter()
                                    .map(|(file, line, note)| {
                                        json!({"file": file, "line": line, "note": note})
                                    })
                                    .collect(),
                            ),
                        );
                    }
                    f.insert("why_it_matters".into(), json!(why));
                    if !cwes.is_empty() {
                        f.insert(
                            "cwe".into(),
                            Value::Array(cwes.iter().map(|n| json!(format!("CWE-{n}"))).collect()),
                        );
                    }
                    if !owasp.is_empty() {
                        f.insert("owasp".into(), json!(owasp));
                    }
                    f.insert("confidence".into(), json!(50));
                    f.insert("status".into(), json!("candidate"));
                    f.insert("pre_existing".into(), json!(true));
                    f.insert(
                        "scanner".into(),
                        json!({"tool": tool, "rule_id": plain(&rule_id, 200)}),
                    );
                    Ok(Value::Object(f))
                })();
                match outcome {
                    Ok(f) => {
                        let class = f["class"].as_str().unwrap_or("other").to_string();
                        let sev = f["severity"].as_str().unwrap_or("medium").to_string();
                        let fid = f["id"].as_str().unwrap_or("").to_string();
                        let file = f["file"].as_str().unwrap_or("").to_string();
                        *by_class.entry(class.clone()).or_default() += 1;
                        *by_severity.entry(sev).or_default() += 1;
                        *by_tool.entry(tool.clone()).or_default() += 1;
                        tools_by_class
                            .entry(class.clone())
                            .or_default()
                            .insert(tool.clone());
                        files_by_class
                            .entry(class.clone())
                            .or_default()
                            .insert(file);
                        ids_by_class.entry(class).or_default().push(fid);
                        findings.push(f);
                        sum.imported += 1;
                        imported += 1;
                    }
                    Err(why) => {
                        *sum.skipped.entry(why.name().into()).or_default() += 1;
                        *skipped_by_reason.entry(why.name().into()).or_default() += 1;
                        skipped += 1;
                        if examples.len() < MAX_SKIPPED_EXAMPLES {
                            let line = loc
                                .and_then(|l| l.pointer("/physicalLocation/region/startLine"))
                                .and_then(Value::as_i64);
                            examples.push(SkippedResult {
                                file: plain(&p.name, 200),
                                tool: tool.clone(),
                                rule: plain(&rule_id, 120),
                                location: match line {
                                    Some(n) => format!("{}:{}", plain(&uri, 200), n),
                                    None => plain(&uri, 200),
                                },
                                reason: why.name().into(),
                            });
                        }
                    }
                }
            }
            summaries.push(sum);
        }
    }

    // ---- write the run (only now; the inputs were all good)
    let run_dir = harness.join(&id);
    std::fs::create_dir_all(&harness)
        .and_then(|_| std::fs::create_dir(&run_dir))
        .map_err(|e| format!("cannot create {}: {}", run_dir.display(), e))?;

    let classes: Vec<&String> = by_class.keys().collect();
    let mut scope = json!({
        "target": strip_verbatim(&target),
        "run_id": id,
        "classes": classes,
        "mode": "import",
    });
    if let Some(c) = git_head(&target) {
        scope["commit"] = json!(c);
    }
    write(
        &run_dir.join("scope.json"),
        &(serde_json::to_string_pretty(&scope).unwrap_or_default() + "\n"),
    )?;
    write(
        &run_dir.join("capabilities.json"),
        &(serde_json::to_string_pretty(&json!({
            "graft": false,
            "indra": true,
            "notes": "imported from SARIF; no recon, threat model or hunt was run",
        }))
        .unwrap_or_default()
            + "\n"),
    )?;
    let import_doc = json!({
        "imported_at": stamp,
        "target": strip_verbatim(&target),
        "results": total,
        "imported": imported,
        "skipped": skipped,
        "inputs": summaries,
        "skipped_examples": examples,
    });
    write(
        &run_dir.join("import.json"),
        &(serde_json::to_string_pretty(&import_doc).unwrap_or_default() + "\n"),
    )?;
    let mut jl = String::new();
    for f in &findings {
        jl.push_str(&serde_json::to_string(f).unwrap_or_default());
        jl.push('\n');
    }
    write(&run_dir.join("findings.jsonl"), &jl)?;

    let mut att = String::new();
    for (class, ids) in &ids_by_class {
        let tools = tools_by_class
            .get(class)
            .map(|t| t.iter().cloned().collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        let fs: Vec<&String> = files_by_class
            .get(class)
            .map(|f| f.iter().collect())
            .unwrap_or_default();
        let mut scope_txt = fs
            .iter()
            .take(10)
            .map(|x| x.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if fs.len() > 10 {
            scope_txt.push_str(&format!(" and {} more file(s)", fs.len() - 10));
        }
        att.push_str(&format!(
            "## [{class}] imported SARIF results - {stamp}\n- technique: imported from {tools} (SARIF)\n- scope: {scope_txt}\n- result: found: {}\n- notes: the scanner's results as candidates; none is verified yet\n\n",
            ids.join(", ")
        ));
    }
    if att.is_empty() {
        att.push_str(&format!(
            "<!-- {stamp}: SARIF import found no usable results; see import.json for what was skipped -->\n"
        ));
    }
    write(&run_dir.join("attempts.md"), &att)?;
    // `latest` is a file holding the run id (references/state-files.md).
    write(&harness.join("latest"), &id)?;

    let run_dir_s = strip_verbatim(&run_dir);
    Ok(ImportSummary {
        next_step: format!(
            "verify with the sh-scanner-triage skill, or: indra review check {} --stage hunt",
            shell_word(&run_dir_s)
        ),
        run_dir: run_dir_s,
        run_id: id,
        target: strip_verbatim(&target),
        results: total,
        imported,
        skipped,
        by_class,
        by_tool,
        by_severity,
        skipped_by_reason,
        inputs: summaries,
        skipped_examples: examples,
    })
}

/// A path as one shell word (quoted only when it needs it).
fn shell_word(p: &str) -> String {
    if p.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-:\\+@%".contains(c))
    {
        p.to_string()
    } else {
        format!("\"{}\"", p.replace('"', "\\\""))
    }
}

/// The summary as text for a person.
pub fn render_text(sum: &ImportSummary) -> String {
    let mut o = String::new();
    o.push_str(&format!("Review run: {}\n", sum.run_dir));
    o.push_str(&format!(
        "{} result(s) read, {} imported as candidates, {} skipped\n",
        sum.results, sum.imported, sum.skipped
    ));
    let list = |m: &BTreeMap<String, usize>| -> String {
        m.iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !sum.by_class.is_empty() {
        o.push_str(&format!("By class: {}\n", list(&sum.by_class)));
        o.push_str(&format!("By tool: {}\n", list(&sum.by_tool)));
        o.push_str(&format!("By severity: {}\n", list(&sum.by_severity)));
    }
    o.push_str("\nInputs:\n");
    for i in &sum.inputs {
        let v = if i.version.is_empty() {
            String::new()
        } else {
            format!(" {}", i.version)
        };
        o.push_str(&format!(
            "  {} - {}{}: {} read, {} imported",
            i.file, i.tool, v, i.results, i.imported
        ));
        if !i.skipped.is_empty() {
            o.push_str(&format!(", skipped: {}", list(&i.skipped)));
        }
        o.push('\n');
    }
    if !sum.skipped_examples.is_empty() {
        o.push_str("\nSkipped:\n");
        for e in sum.skipped_examples.iter().take(10) {
            o.push_str(&format!(
                "  {} {} ({}): {}\n",
                e.rule, e.location, e.tool, e.reason
            ));
        }
        if sum.skipped > 10 {
            o.push_str(&format!(
                "  and {} more (see import.json)\n",
                sum.skipped - 10
            ));
        }
    }
    o.push_str(&format!("\nNext: {}\n", sum.next_step));
    o
}

/// `indra review import`.
pub fn run(a: ImportArgs) -> Result<ExitCode, String> {
    let mut inputs = Vec::new();
    for f in &a.files {
        let len = std::fs::metadata(f)
            .map_err(|e| format!("{}: {}", f.display(), e))?
            .len();
        if len > MAX_INPUT_BYTES {
            return Err(format!(
                "{}: {} bytes is more than the {} byte limit for one SARIF file",
                f.display(),
                len,
                MAX_INPUT_BYTES
            ));
        }
        let b = std::fs::read(f).map_err(|e| format!("{}: {}", f.display(), e))?;
        inputs.push(SarifInput {
            name: f
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| f.display().to_string()),
            text: String::from_utf8_lossy(&b).into_owned(),
        });
    }
    let sum = import_sarif(&inputs, &a.target, a.run_id.as_deref())?;
    if a.json {
        println!("{}", serde_json::to_string_pretty(&sum).unwrap_or_default());
    } else {
        print!("{}", render_text(&sum));
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::review_check::{check_run, Stage};

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "indra-import-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&d).expect("scratch dir");
        d
    }

    const DB: &str = "import sqlite3\n\ndef search(term):\n    q = \"SELECT * FROM t WHERE a = '%s'\" % term\n    return conn.execute(q)\n\ndef other():\n    return 1\n";
    const VIEW: &str = "from flask import redirect, request\n\ndef go():\n    return redirect(request.args.get(\"next\"))\n";

    fn target() -> PathBuf {
        let t = scratch("t");
        std::fs::create_dir_all(t.join("app")).expect("mkdir");
        std::fs::write(t.join("app/db.py"), DB).expect("write");
        std::fs::write(t.join("app/views.py"), VIEW).expect("write");
        std::fs::write(t.join("requirements.txt"), "flask==0.12\n").expect("write");
        t
    }

    fn loc(uri: &str, line: i64) -> Value {
        json!({"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}})
    }

    /// A Semgrep-shaped file: rules found by id, CWE and OWASP in tags, security-severity.
    fn semgrep() -> SarifInput {
        let doc = json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Semgrep OSS", "semanticVersion": "1.80.0", "rules": [
                    {"id": "python.lang.security.audit.sqli", "name": "python.lang.security.audit.sqli",
                     "shortDescription": {"text": "Semgrep Finding: python.lang.security.audit.sqli"},
                     "defaultConfiguration": {"level": "error"},
                     "properties": {"tags": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')", "OWASP-A03:2021 - Injection", "security"],
                                    "security-severity": "8.1"}},
                    {"id": "python.flask.security.open-redirect", "name": "open-redirect",
                     "shortDescription": {"text": "Open redirect"},
                     "defaultConfiguration": {"level": "warning"},
                     "properties": {"tags": ["CWE-601: URL Redirection to Untrusted Site", "OWASP-A01:2021 - Broken Access Control"]}}
                ]}},
                "results": [
                    {"ruleId": "python.lang.security.audit.sqli", "level": "error",
                     "message": {"text": "Detected a formatted string in a SQL statement; use a parameterized query instead."},
                     "locations": [loc("app/db.py", 4)],
                     "codeFlows": [{"threadFlows": [{"locations": [
                         {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 3}}, "message": {"text": "term"}}},
                         {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 4}}, "message": {"text": "formatted into the query"}}}
                     ]}]}]},
                    // the same rule at the same place: imported once
                    {"ruleId": "python.lang.security.audit.sqli", "message": {"text": "dup"}, "locations": [loc("app/db.py", 4)]},
                    {"ruleId": "python.flask.security.open-redirect",
                     "message": {"text": "Data from request is passed to redirect()."},
                     "locations": [loc("app/views.py", 4)]},
                    // a file that does not exist, one outside the target, one past the end, no region
                    {"ruleId": "python.lang.security.audit.sqli", "message": {"text": "gone"}, "locations": [loc("app/missing.py", 1)]},
                    {"ruleId": "python.lang.security.audit.sqli", "message": {"text": "away"}, "locations": [loc("../outside.py", 1)]},
                    {"ruleId": "python.lang.security.audit.sqli", "message": {"text": "far"}, "locations": [loc("app/db.py", 400)]},
                    {"ruleId": "python.lang.security.audit.sqli", "message": {"text": "none"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}}}]}
                ]
            }]
        });
        SarifInput {
            name: "semgrep.sarif".into(),
            text: doc.to_string(),
        }
    }

    /// A CodeQL-shaped file: rules by index, `external/cwe/cwe-089` tags, uriBaseId, file URIs.
    fn codeql(target: &Path) -> SarifInput {
        let abs = format!("file://{}", target.join("app/views.py").display())
            .replace('\\', "/")
            .replace("file://C:", "file:///C:");
        let doc = json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.17.5", "rules": [
                    {"id": "py/sql-injection", "name": "py/sql-injection",
                     "shortDescription": {"text": "SQL query built from user-controlled sources"},
                     "properties": {"tags": ["security", "external/cwe/cwe-089", "external/owasp/owasp-a03"], "security-severity": "8.8"}},
                    {"id": "py/url-redirection", "shortDescription": {"text": "URL redirection from remote source"},
                     "properties": {"tags": ["security", "external/cwe/cwe-601"], "security-severity": "6.1"}},
                    {"id": "py/some-quality-rule", "shortDescription": {"text": "Unused import"}}
                ]}},
                "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///home/runner/work/app/"}},
                "results": [
                    {"ruleId": "py/sql-injection", "ruleIndex": 0, "level": "error",
                     "message": {"text": "This SQL query depends on a [user-provided value](1)."},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 4, "endLine": 5}}}]},
                    {"ruleId": "py/url-redirection", "ruleIndex": 1,
                     "message": {"text": "Untrusted URL redirection depends on a user-provided value."},
                     "locations": [loc(&abs, 4)]},
                    {"ruleId": "py/some-quality-rule", "ruleIndex": 2, "level": "note",
                     "message": {"text": "Import of 'x' is not used."},
                     "locations": [loc("app/views.py", 1)],
                     "suppressions": [{"kind": "inSource"}]}
                ]
            }]
        });
        SarifInput {
            name: "codeql.sarif".into(),
            text: doc.to_string(),
        }
    }

    fn lines(run: &Path) -> Vec<Value> {
        std::fs::read_to_string(run.join("findings.jsonl"))
            .expect("findings")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json line"))
            .collect()
    }

    fn passes(run: &Path, stage: Stage) {
        let rep = check_run(run, stage, None).expect("check");
        let errs: Vec<String> = rep
            .problems
            .iter()
            .filter(|p| p.severity == "error")
            .map(|p| p.message.clone())
            .collect();
        assert!(errs.is_empty(), "{errs:?}");
    }

    #[test]
    fn the_class_table() {
        let cases: &[(u32, &str)] = &[
            (89, "sqli"),
            (79, "xss"),
            (918, "ssrf"),
            (1336, "injection"),
            (78, "injection"),
            (73, "path-traversal"),
            (502, "deserialization"),
            (611, "xxe"),
            (601, "open-redirect"),
            (352, "csrf"),
            (798, "secrets"),
            (916, "crypto"),
            (295, "crypto"),
            (639, "access-control"),
            (863, "access-control"),
            (620, "auth"),
            (434, "file-upload"),
            (367, "race-conditions"),
            (1004, "misconfig"),
            (1395, "ci-cd"),
        ];
        for (n, c) in cases {
            assert_eq!(class_for_cwe(*n), Some(*c), "CWE-{n}");
        }
        assert_eq!(class_for_cwe(117), None);
        for (n, _) in cases {
            assert!(crate::review_check::CLASSES.contains(&class_for_cwe(*n).unwrap()));
        }
        // Keywords when no CWE is given.
        assert_eq!(
            keyword_class("python.django.security.audit.sql-injection"),
            Some("sqli")
        );
        assert_eq!(
            keyword_class("B608:hardcoded_sql_expressions"),
            Some("sqli")
        );
        assert_eq!(keyword_class("generic-api-key"), Some("secrets"));
        assert_eq!(
            keyword_class("py/weak-sensitive-data-hashing"),
            Some("crypto")
        );
        assert_eq!(
            keyword_class("javascript.lang.security.detect-eval"),
            Some("injection")
        );
        assert_eq!(
            keyword_class("python.flask.debug-enabled"),
            Some("misconfig")
        );
        assert_eq!(keyword_class("py/unused-import"), None);
        // Tokens, not substrings: "retrieval" is not eval.
        assert_eq!(keyword_class("retrieval-augmented"), None);
        let semgrep_rule = json!({"tags": ["CWE-89: x"]});
        let _ = semgrep_rule;
        assert_eq!(
            classify("Trivy", "CVE-2024-1234", None, &[79]),
            "dependency"
        );
        assert_eq!(classify("osv-scanner", "OSV-1", None, &[]), "dependency");
        assert_eq!(classify("Semgrep", "x.y.z", None, &[89, 79]), "sqli");
        assert_eq!(classify("Semgrep", "x.y.z", None, &[117]), "other");
    }

    #[test]
    fn taxonomy_forms() {
        let rule = Rule {
            id: "r".into(),
            name: String::new(),
            short: String::new(),
            props: None,
            level: None,
            raw: &Value::Null,
        };
        let r = json!({"properties": {"tags": ["external/cwe/cwe-089", "CWE-79: Cross-site Scripting", "external/owasp/owasp-a03", "OWASP-A01:2021 - Broken Access Control"], "cwe": 918}});
        let (c, o) = taxonomy(Some(&rule), &r);
        assert_eq!(c, vec![89, 79, 918]);
        assert!(
            o.contains(&"A01:2021-Broken Access Control".to_string()),
            "{o:?}"
        );
    }

    #[test]
    fn masking_covers_quoted_literals_and_long_tokens() {
        let (m, h) = mask_line("KEY = os.environ.get(\"JWT\", \"Abcd1234Efgh5678\")  # ok");
        assert_eq!(m, "KEY = os.environ.get(\"JWT\", \"****\")  # ok");
        assert_eq!(h, vec!["Abcd1234Efgh5678".to_string()]);
        let (m, h) = mask_line("token: ghp_ABCDEFGHIJKLMNOPQRSTUVWX1234 end");
        assert_eq!(m, "token: **** end");
        assert_eq!(h.len(), 1);
        // short literals and short words stay
        let (m, h) = mask_line("a = 'short' + b + \"1234567\"");
        assert_eq!(m, "a = 'short' + b + \"1234567\"");
        assert!(h.is_empty());
        // an unterminated quote does not hide the rest of the line
        let (m, _) = mask_line("x = \"abc and 12345678901234567890");
        assert_eq!(m, "x = \"abc and ****");
        assert_eq!(
            describe_value("Abcd1234"),
            "8 characters, mixed case and digits"
        );
        assert_eq!(describe_value("abcdefgh"), "8 characters, lower case");
    }

    #[test]
    fn secrets_evidence_is_masked_and_the_hunt_check_accepts_it() {
        let t = scratch("secrets");
        std::fs::create_dir_all(t.join("app")).expect("mkdir");
        let secret = "Zk3pQ9vXa81LmN04bYtR77sWcD5eHfGu";
        std::fs::write(
            t.join("app/config.py"),
            format!(
                "import os\n\nJWT_SECRET = os.environ.get(\"JWT_SECRET\", \"{secret}\")\nJWT_ALGORITHM = \"HS256\"\n"
            ),
        )
        .expect("write");
        let doc = json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "gitleaks", "rules": [
                    {"id": "generic-api-key", "shortDescription": {"text": "Detected a Generic API Key"}}
                ]}},
                "results": [{"ruleId": "generic-api-key", "level": "error",
                    "message": {"text": "generic-api-key has detected secret for file app/config.py."},
                    "locations": [loc("app/config.py", 3)]}]
            }]
        });
        let input = SarifInput {
            name: "gitleaks.sarif".into(),
            text: doc.to_string(),
        };
        let sum = import_sarif(&[input], &t, Some("run-20260101-000001")).expect("import");
        assert_eq!(sum.imported, 1, "{sum:#?}");
        let run = t.join(".security-harness/run-20260101-000001");
        let raw = std::fs::read_to_string(run.join("findings.jsonl")).expect("findings");
        assert!(!raw.contains(secret), "the secret was written: {raw}");
        let f = lines(&run);
        assert_eq!(f[0]["class"], "secrets");
        assert_eq!(
            f[0]["evidence"],
            "app/config.py:3\nJWT_SECRET = os.environ.get(\"****\", \"****\")  (2 values masked; longest 32 characters, mixed case and digits)\napp/config.py:4\nJWT_ALGORITHM = \"HS256\""
        );
        passes(&run, Stage::Hunt);
    }

    #[test]
    fn a_secret_on_the_next_line_is_masked_too() {
        let t = scratch("secrets-adjacent");
        std::fs::create_dir_all(t.join("app")).expect("mkdir");
        let one = "Zk3pQ9vXa81LmN04bYtR77sWcD5eHfGu";
        let two = "Qw8rTy2uIo4pAs6dFg0hJk3lZx9cVb1n";
        std::fs::write(
            t.join("app/config.py"),
            format!(
                "import os\n\nAWS_KEY = \"{one}\"\nAWS_SECRET = \"{two}\"\n\nDEBUG_MODE = False\n"
            ),
        )
        .expect("write");
        let doc = json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "gitleaks", "rules": [
                    {"id": "generic-api-key", "shortDescription": {"text": "Detected a Generic API Key"}}
                ]}},
                "results": [{"ruleId": "generic-api-key", "level": "error",
                    "message": {"text": "generic-api-key has detected secret for file app/config.py."},
                    "locations": [loc("app/config.py", 3)]}]
            }]
        });
        let input = SarifInput {
            name: "gitleaks.sarif".into(),
            text: doc.to_string(),
        };
        let sum = import_sarif(&[input], &t, Some("run-20260101-000002")).expect("import");
        assert_eq!(sum.imported, 1, "{sum:#?}");
        let run = t.join(".security-harness/run-20260101-000002");
        let raw = std::fs::read_to_string(run.join("findings.jsonl")).expect("findings");
        assert!(
            !raw.contains(one) && !raw.contains(two),
            "a secret was written: {raw}"
        );
        let f = lines(&run);
        let ev = f[0]["evidence"].as_str().unwrap();
        assert!(ev.contains("AWS_SECRET = \"****\"  (value masked;"), "{ev}");
        // one clean real line is still there for the checker
        assert!(ev.contains("DEBUG_MODE = False"), "{ev}");
        passes(&run, Stage::Hunt);
    }

    #[test]
    fn imports_two_tool_shapes_into_a_run_that_passes_the_checks() {
        let t = target();
        let sum = import_sarif(&[semgrep(), codeql(&t)], &t, Some("run-20260101-000000"))
            .expect("import");
        assert_eq!(sum.results, 10);
        // semgrep: sqli + redirect; codeql: sqli + redirect (file:// uri); the suppressed one is out
        assert_eq!(sum.imported, 4, "{sum:#?}");
        assert_eq!(sum.skipped_by_reason.get("duplicate"), Some(&1));
        assert_eq!(sum.skipped_by_reason.get("file-missing"), Some(&1));
        assert_eq!(sum.skipped_by_reason.get("outside-target"), Some(&1));
        assert_eq!(sum.skipped_by_reason.get("line-past-end"), Some(&1));
        assert_eq!(sum.skipped_by_reason.get("no-line"), Some(&1));
        assert_eq!(sum.skipped_by_reason.get("suppressed"), Some(&1));
        assert_eq!(sum.by_class.get("sqli"), Some(&2));
        assert_eq!(sum.by_class.get("open-redirect"), Some(&2));
        assert_eq!(sum.by_tool.get("CodeQL"), Some(&2));

        let run = t.join(".security-harness/run-20260101-000000");
        assert_eq!(
            std::fs::read_to_string(t.join(".security-harness/latest")).expect("latest"),
            "run-20260101-000000"
        );
        for f in [
            "scope.json",
            "capabilities.json",
            "import.json",
            "findings.jsonl",
            "attempts.md",
        ] {
            assert!(run.join(f).is_file(), "{f}");
        }
        let f = lines(&run);
        assert_eq!(f.len(), 4);
        let sqli = &f[0];
        assert_eq!(sqli["id"], "SH-SQLI-001");
        assert_eq!(sqli["class"], "sqli");
        assert_eq!(sqli["severity"], "high");
        assert_eq!(sqli["status"], "candidate");
        assert_eq!(sqli["confidence"], 50);
        assert_eq!(sqli["pre_existing"], true);
        assert_eq!(sqli["file"], "app/db.py");
        assert_eq!(sqli["line"], 4);
        assert_eq!(sqli["cwe"], json!(["CWE-89"]));
        assert_eq!(sqli["owasp"], json!(["A03:2021-Injection"]));
        // The title restates the rule id, so the message is used.
        assert!(sqli["title"]
            .as_str()
            .unwrap()
            .starts_with("Detected a formatted string"));
        assert!(sqli["evidence"]
            .as_str()
            .unwrap()
            .contains("SELECT * FROM t"));
        assert_eq!(sqli["data_flow"].as_array().unwrap().len(), 2);
        assert_eq!(
            sqli["data_flow"][0],
            json!({"file": "app/db.py", "line": 3, "note": "term"})
        );
        // CodeQL: rule by index, severity from security-severity 8.8, link text kept, region of two lines
        let cq = f
            .iter()
            .find(|x| x["scanner"]["tool"] == "CodeQL" && x["class"] == "sqli")
            .unwrap();
        assert_eq!(cq["severity"], "high");
        assert_eq!(cq["title"], "SQL query built from user-controlled sources");
        assert!(cq["why_it_matters"]
            .as_str()
            .unwrap()
            .contains("a user-provided value."));
        assert_eq!(cq["evidence"].as_str().unwrap().lines().count(), 2);
        // the `file://` absolute uri resolved to a path under the target
        let rd = f
            .iter()
            .find(|x| x["scanner"]["tool"] == "CodeQL" && x["class"] == "open-redirect")
            .unwrap();
        assert_eq!(rd["file"], "app/views.py");
        assert_eq!(rd["severity"], "medium");

        let att = std::fs::read_to_string(run.join("attempts.md")).expect("attempts");
        assert!(att.contains("## [sqli] imported SARIF results - "));
        assert!(att.contains("- technique: imported from CodeQL, Semgrep OSS (SARIF)"));
        assert!(att.contains("- result: found: SH-SQLI-001, SH-SQLI-002"));

        passes(&run, Stage::Setup);
        passes(&run, Stage::Hunt);
        passes(&run, Stage::All);
        let scope: Value =
            serde_json::from_str(&std::fs::read_to_string(run.join("scope.json")).unwrap())
                .unwrap();
        assert_eq!(scope["mode"], "import");
        assert_eq!(scope["classes"], json!(["open-redirect", "sqli"]));
        let imp: Value =
            serde_json::from_str(&std::fs::read_to_string(run.join("import.json")).unwrap())
                .unwrap();
        assert_eq!(imp["inputs"][0]["tool"], "Semgrep OSS");
        assert_eq!(imp["inputs"][0]["version"], "1.80.0");
        std::fs::remove_dir_all(&t).ok();
    }

    #[test]
    fn short_regions_and_short_messages_still_pass_the_check() {
        let t = target();
        std::fs::write(
            t.join("app/tiny.py"),
            "def f():\n    x = 1\n    }\n    return x\n",
        )
        .unwrap();
        // A dependency scanner result on a manifest, a one-word message, a region of a short line.
        let doc = json!({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Trivy", "version": "0.50.0", "rules": [
            {"id": "CVE-2018-1000656", "shortDescription": {"text": "flask: DoS via crafted JSON"}, "properties": {"tags": ["vulnerability", "security", "HIGH"], "security-severity": "7.5"}}]}},
        "results": [
            {"ruleId": "CVE-2018-1000656", "ruleIndex": 0, "level": "error", "message": {"text": "Package: flask"}, "locations": [loc("requirements.txt", 1)]},
            {"ruleId": "custom.rule", "message": {"text": "Bad"}, "locations": [loc("app/tiny.py", 3)]}
        ]}]});
        let input = SarifInput {
            name: "trivy.sarif".into(),
            text: doc.to_string(),
        };
        let sum = import_sarif(&[input], &t, None).expect("import");
        assert_eq!(sum.imported, 2, "{sum:#?}");
        assert_eq!(sum.by_class.get("dependency"), Some(&1));
        assert_eq!(sum.by_class.get("other"), Some(&1));
        assert!(sum.run_id.starts_with("run-"));
        let run = PathBuf::from(&sum.run_dir);
        passes(&run, Stage::Setup);
        passes(&run, Stage::Hunt);
        let f = lines(&run);
        assert_eq!(f[0]["id"], "SH-DEPENDENCY-001");
        assert_eq!(f[0]["severity"], "high");
        // a second import in the same second gets its own run folder
        let again = import_sarif(
            &[SarifInput {
                name: "t.sarif".into(),
                text: doc.to_string(),
            }],
            &t,
            None,
        )
        .expect("import");
        assert_ne!(again.run_id, sum.run_id);
        std::fs::remove_dir_all(&t).ok();
    }

    #[test]
    fn an_import_of_nothing_usable_is_still_a_valid_run() {
        let t = target();
        let doc = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]});
        let sum = import_sarif(
            &[SarifInput {
                name: "e.sarif".into(),
                text: doc.to_string(),
            }],
            &t,
            Some("run-1"),
        )
        .expect("import");
        assert_eq!(sum.imported, 0);
        let run = PathBuf::from(&sum.run_dir);
        passes(&run, Stage::Setup);
        passes(&run, Stage::Hunt);
        std::fs::remove_dir_all(&t).ok();
    }

    #[test]
    fn not_sarif_and_bad_run_ids_are_refused_before_anything_is_written() {
        let t = target();
        let bad = SarifInput {
            name: "a.json".into(),
            text: "{\"hello\": 1}".into(),
        };
        let e = import_sarif(&[bad], &t, None).unwrap_err();
        assert!(
            e.contains("not SARIF")
                && e.contains("semgrep scan --sarif")
                && e.contains("trivy fs --format sarif"),
            "{e}"
        );
        let e = import_sarif(
            &[SarifInput {
                name: "b".into(),
                text: "nope".into(),
            }],
            &t,
            None,
        )
        .unwrap_err();
        assert!(e.contains("gitleaks detect"), "{e}");
        assert!(!t.join(".security-harness").exists());
        for id in ["latest", "../x", "run-a/b", "run- x"] {
            assert!(import_sarif(&[semgrep()], &t, Some(id)).is_err(), "{id}");
        }
        assert!(!t.join(".security-harness").exists());
        import_sarif(&[semgrep()], &t, Some("run-9")).expect("first");
        let e = import_sarif(&[semgrep()], &t, Some("run-9")).unwrap_err();
        assert!(e.contains("already exists"), "{e}");
        std::fs::remove_dir_all(&t).ok();
    }

    #[test]
    fn locating_files() {
        let t = target().canonicalize().unwrap();
        let rel = |u: &str, b: Option<&str>| locate(u, b, &t).map(|l| l.rel);
        assert_eq!(rel("app/db.py", None), Ok("app/db.py".to_string()));
        assert_eq!(rel("./app/db.py", None), Ok("app/db.py".to_string()));
        assert_eq!(rel("app\\db.py", None), Ok("app/db.py".to_string()));
        assert_eq!(rel("db.py", Some("app")), Ok("app/db.py".to_string()));
        assert_eq!(rel("app/x/../db.py", None), Ok("app/db.py".to_string()));
        assert_eq!(rel("app/nope.py", None), Err(Skip::FileMissing));
        assert_eq!(rel("../etc/passwd", None), Err(Skip::OutsideTarget));
        assert_eq!(rel("", None), Err(Skip::NoLocation));
        assert_eq!(rel("app", None), Err(Skip::FileMissing));
        let abs = format!("file://{}", t.join("app/db.py").display()).replace('\\', "/");
        let abs = abs.replace("file://C:", "file:///C:");
        assert_eq!(rel(&abs, None), Ok("app/db.py".to_string()));
        assert_eq!(
            rel("file:///definitely/not/here/x.py", None),
            Err(Skip::OutsideTarget)
        );
        assert_eq!(uri_path("file:///C:/a%20b/c.py"), "C:/a b/c.py");
        assert_eq!(uri_path("app/%2e%2e/x"), "app/../x");
        #[cfg(unix)]
        {
            // A symlink that leaves the target is not followed.
            let out = scratch("out");
            std::fs::write(out.join("secret.txt"), "top secret value\n").unwrap();
            std::os::unix::fs::symlink(out.join("secret.txt"), t.join("link.txt")).unwrap();
            assert_eq!(rel("link.txt", None), Err(Skip::OutsideTarget));
            std::fs::remove_dir_all(&out).ok();
        }
        std::fs::remove_dir_all(&t).ok();
    }

    #[test]
    fn severity_bands_and_levels() {
        let sev = |props: Value, level: Option<&str>| {
            let mut r = json!({ "properties": props });
            if let Some(l) = level {
                r["level"] = json!(l);
            }
            severity_of(None, &r)
        };
        assert_eq!(sev(json!({"security-severity": "9.8"}), None), "critical");
        assert_eq!(sev(json!({"security-severity": 7.0}), Some("note")), "high");
        assert_eq!(sev(json!({"security-severity": "4.0"}), None), "medium");
        assert_eq!(sev(json!({"security-severity": "3.9"}), None), "low");
        assert_eq!(sev(json!({"security-severity": "0.0"}), None), "info");
        assert_eq!(sev(json!({}), Some("error")), "high");
        assert_eq!(sev(json!({}), Some("warning")), "medium");
        assert_eq!(sev(json!({}), Some("note")), "low");
        assert_eq!(sev(json!({}), None), "medium");
    }

    #[test]
    fn text_output_names_the_next_step() {
        let t = target();
        let sum = import_sarif(&[semgrep()], &t, Some("run-2")).expect("import");
        let text = render_text(&sum);
        assert!(text.contains("Review run: "), "{text}");
        assert!(text.contains("By class: open-redirect 1, sqli 1"), "{text}");
        assert!(
            text.contains("verify with the sh-scanner-triage skill, or: indra review check "),
            "{text}"
        );
        assert!(text.contains("--stage hunt"));
        std::fs::remove_dir_all(&t).ok();
    }
}
