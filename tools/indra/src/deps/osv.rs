//! Known vulnerabilities for pinned packages, from the OSV API or from OSV
//! advisories saved on disk. Read-only: the API is only queried, never written to.
//!
//! The API path sends package names and versions to api.osv.dev through `curl`
//! (no shell, a timeout, the request on stdin). The offline path matches saved
//! advisories itself: ecosystem and name, the explicit `versions`, then ranges.
//! A comparison that cannot be made is reported as `uncertain`, not dropped.
//!
//! Everything read from the network or from advisory files is untrusted data.

use super::ver::{self, Ver};
use super::{severity_rank, AuditResult, CvssInfo, Package, Vulnerability};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const API: &str = "https://api.osv.dev";
/// OSV accepts at most this many queries in one `querybatch` call.
pub const BATCH: usize = 1000;
/// At most this many distinct advisories are fetched in full.
pub const MAX_VULNS: usize = 400;
const PAGES: usize = 20;
const MAX_FILE: u64 = 128 * 1024 * 1024;

/// Where the advisories come from.
#[derive(Clone, Debug)]
pub enum Source {
    /// The OSV API (network).
    Osv,
    /// A file or folder of OSV-format JSON (offline).
    Advisories(PathBuf),
}

/// `(method, url, body)` -> the response body. Replaced in tests by recorded answers.
pub type Fetch<'a> = dyn Fn(&str, &str, Option<&str>) -> Result<String, String> + Sync + 'a;

// ---- shared helpers ---------------------------------------------------------------------------

/// PyPI names compare with `-`, `_` and `.` equal and case folded; NuGet and
/// Packagist names ignore case; the others are exact.
pub fn normalize_name(eco: &str, name: &str) -> String {
    match eco.to_ascii_lowercase().as_str() {
        "pypi" => {
            let mut out = String::new();
            let mut last_sep = false;
            for c in name.chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !last_sep {
                        out.push('-');
                    }
                    last_sep = true;
                } else {
                    out.extend(c.to_lowercase());
                    last_sep = false;
                }
            }
            out
        }
        "nuget" | "packagist" => name.to_lowercase(),
        _ => name.to_string(),
    }
}

fn pinned(p: &Package) -> bool {
    !p.version.is_empty()
}

/// The distinct `(ecosystem, name, version)` triples that can be looked up.
pub fn queryable(packages: &[Package]) -> Vec<(String, String, String)> {
    let set: BTreeSet<(String, String, String)> = packages
        .iter()
        .filter(|p| pinned(p))
        .map(|p| (p.ecosystem.clone(), p.name.clone(), p.version.clone()))
        .collect();
    set.into_iter().collect()
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 120
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// A version as OSV and the lock files may spell it: Go's leading `v` is dropped.
fn bare(v: &str) -> &str {
    v.trim().strip_prefix('v').unwrap_or(v.trim())
}

fn same_version(a: &str, b: &str) -> bool {
    match ver::compare(a, b) {
        Some(o) => o == Ordering::Equal,
        None => bare(a) == bare(b),
    }
}

// ---- matching an advisory to a package ---------------------------------------------------------

#[derive(Debug, PartialEq)]
enum Verdict {
    No,
    Uncertain,
    /// ("version" or "range", the fixed versions of the matching range)
    Yes(&'static str, Vec<String>),
}

#[derive(Debug, PartialEq)]
enum Tri {
    No,
    Uncertain,
    Yes,
}

fn event_pairs(events: &[Value]) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    for e in events {
        for k in ["introduced", "fixed", "last_affected"] {
            if let Some(s) = e.get(k).and_then(Value::as_str) {
                v.push((
                    match k {
                        "introduced" => "introduced",
                        "fixed" => "fixed",
                        _ => "last_affected",
                    },
                    s.to_string(),
                ));
            }
        }
    }
    v
}

/// Whether `version` falls inside the range's events (introduced, fixed, last_affected).
fn range_contains(events: &[Value], version: &str) -> Tri {
    let Some(v) = ver::parse(version) else {
        return Tri::Uncertain;
    };
    let mut evs: Vec<(&str, Ver)> = Vec::new();
    for (k, s) in event_pairs(events) {
        let Some(p) = ver::parse(&s) else {
            return Tri::Uncertain;
        };
        evs.push((k, p));
    }
    if evs.is_empty() {
        return Tri::Uncertain;
    }
    evs.sort_by(|a, b| a.1.cmp(&b.1));
    let mut affected = false;
    for (k, e) in &evs {
        match *k {
            "introduced" => {
                if v >= *e {
                    affected = true;
                }
            }
            "fixed" => {
                if v >= *e {
                    affected = false;
                }
            }
            _ => {
                if v > *e {
                    affected = false;
                }
            }
        }
    }
    if affected {
        Tri::Yes
    } else {
        Tri::No
    }
}

fn is_numeric_range(r: &Value) -> bool {
    matches!(str_of(r, "type"), "SEMVER" | "ECOSYSTEM")
}

fn fixed_of(range: &Value) -> Vec<String> {
    range
        .get("events")
        .and_then(Value::as_array)
        .map(|e| {
            e.iter()
                .filter_map(|x| x.get("fixed").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn sort_versions(v: &mut Vec<String>) {
    v.sort_by(|a, b| match (ver::parse(a), ver::parse(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp(b),
    });
    v.dedup();
}

/// How one `affected` entry treats `version`.
fn judge_entry(entry: &Value, version: &str) -> Verdict {
    let versions = entry.get("versions").and_then(Value::as_array);
    if versions
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|x| same_version(x, version))
    {
        // The advisory names this exact version: report the fixed versions of its ranges.
        let mut fixed: Vec<String> = entry
            .get("ranges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|r| is_numeric_range(r))
            .flat_map(fixed_of)
            .collect();
        sort_versions(&mut fixed);
        return Verdict::Yes("version", fixed);
    }
    let ranges: Vec<&Value> = entry
        .get("ranges")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| is_numeric_range(r))
        .collect();
    let mut uncertain = false;
    for r in &ranges {
        let events = r.get("events").and_then(Value::as_array);
        match range_contains(events.map(Vec::as_slice).unwrap_or(&[]), version) {
            Tri::Yes => {
                let mut f = fixed_of(r);
                sort_versions(&mut f);
                return Verdict::Yes("range", f);
            }
            Tri::Uncertain => uncertain = true,
            Tri::No => {}
        }
    }
    let has_versions = versions.is_some_and(|v| !v.is_empty());
    if uncertain || (ranges.is_empty() && !has_versions) {
        // Nothing to compare with (only git ranges, or no ranges at all), or a
        // version this comparison does not understand.
        return Verdict::Uncertain;
    }
    Verdict::No
}

fn entry_matches(entry: &Value, eco: &str, name: &str) -> bool {
    let p = entry.get("package");
    let e = p.map(|p| str_of(p, "ecosystem")).unwrap_or("");
    let n = p.map(|p| str_of(p, "name")).unwrap_or("");
    e.eq_ignore_ascii_case(eco) && normalize_name(eco, n) == normalize_name(eco, name)
}

/// Whether an advisory affects the package version. Entries for other packages are ignored.
fn judge(adv: &Value, eco: &str, name: &str, version: &str) -> Verdict {
    let mut best = Verdict::No;
    let mut any_entry = false;
    for entry in adv
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if !entry_matches(entry, eco, name) {
            continue;
        }
        any_entry = true;
        match judge_entry(entry, version) {
            Verdict::Yes(k, f) => {
                // prefer an exact version match over a range match
                if k == "version" {
                    return Verdict::Yes(k, f);
                }
                best = Verdict::Yes(k, f);
            }
            Verdict::Uncertain => {
                if best == Verdict::No {
                    best = Verdict::Uncertain;
                }
            }
            Verdict::No => {}
        }
    }
    let _ = any_entry;
    best
}

/// The fixed versions for a package when the API (not this code) said it is affected.
fn fixed_for(adv: &Value, eco: &str, name: &str, version: &str) -> (&'static str, Vec<String>) {
    match judge(adv, eco, name, version) {
        Verdict::Yes(k, f) => (k, f),
        _ => {
            let mut all: Vec<String> = adv
                .get("affected")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|e| entry_matches(e, eco, name))
                .flat_map(|e| {
                    e.get("ranges")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter(|r| is_numeric_range(r))
                        .flat_map(fixed_of)
                        .collect::<Vec<_>>()
                })
                .collect();
            sort_versions(&mut all);
            ("api", all)
        }
    }
}

// ---- severity ----------------------------------------------------------------------------------

fn label(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Some("critical"),
        "high" => Some("high"),
        "moderate" | "medium" => Some("medium"),
        "low" => Some("low"),
        _ => None,
    }
}

/// Severity from a CVSS v3 vector (through `crate::cvss`), else the advisory's own label, else `unknown`.
pub fn severity_of(adv: &Value) -> (String, Option<CvssInfo>) {
    for s in adv
        .get("severity")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if !matches!(str_of(s, "type"), "CVSS_V3" | "CVSS_V31" | "CVSS_V30") {
            continue;
        }
        let vector = str_of(s, "score").trim().to_string();
        if let Ok(sc) = crate::cvss::score(&vector) {
            let band = crate::cvss::severity(sc.score);
            // A 0.0 base score has no band; keep the label if the advisory has one.
            if band != "none" {
                return (
                    band.to_string(),
                    Some(CvssInfo {
                        vector,
                        score: sc.score,
                    }),
                );
            }
            return (
                "low".into(),
                Some(CvssInfo {
                    vector,
                    score: sc.score,
                }),
            );
        }
    }
    let mut labels: Vec<&Value> = vec![];
    if let Some(d) = adv.get("database_specific") {
        labels.push(d);
    }
    for e in adv
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for k in ["database_specific", "ecosystem_specific"] {
            if let Some(d) = e.get(k) {
                labels.push(d);
            }
        }
    }
    for d in labels {
        if let Some(l) = d.get("severity").and_then(Value::as_str).and_then(label) {
            return (l.to_string(), None);
        }
    }
    ("unknown".into(), None)
}

fn url_of(adv: &Value, id: &str) -> String {
    let refs: Vec<&Value> = adv
        .get("references")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();
    for want in ["ADVISORY", "WEB"] {
        for r in &refs {
            let u = str_of(r, "url");
            if str_of(r, "type") == want
                && u.starts_with("https://")
                && !u.contains(char::is_whitespace)
            {
                return u.to_string();
            }
        }
    }
    format!("https://osv.dev/vulnerability/{}", id)
}

fn aliases_of(adv: &Value) -> Vec<String> {
    let id = str_of(adv, "id");
    let mut a: Vec<String> = adv
        .get("aliases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|s| *s != id)
        .map(str::to_string)
        .collect();
    a.sort_by_key(|s| !s.starts_with("CVE-"));
    a.dedup();
    a
}

fn one_line(s: &str, max: usize) -> String {
    let t: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() > max {
        let mut o: String = t.chars().take(max.saturating_sub(3)).collect();
        o.push_str("...");
        o
    } else {
        t
    }
}

fn summary_of(adv: &Value) -> String {
    let s = str_of(adv, "summary");
    if !s.trim().is_empty() {
        return one_line(s, 300);
    }
    one_line(str_of(adv, "details"), 200)
}

/// Longest `details` text kept, in characters.
pub const MAX_DETAILS: usize = 3000;
/// Marker appended to a `details` text that was cut.
pub const CUT_MARKER: &str = "... (cut)";
const MAX_SYMBOLS: usize = 500;

/// The advisory's `details`: control characters other than line breaks
/// removed (CR LF and CR become LF, a tab a space), cut at [`MAX_DETAILS`]
/// characters with [`CUT_MARKER`] when longer.
fn details_of(adv: &Value) -> String {
    let raw = str_of(adv, "details")
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let t: String = raw
        .chars()
        .filter_map(|c| match c {
            '\n' => Some('\n'),
            '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect();
    let t = t.trim();
    if t.chars().count() > MAX_DETAILS {
        let mut o: String = t.chars().take(MAX_DETAILS).collect();
        o.push_str(CUT_MARKER);
        o
    } else {
        t.to_string()
    }
}

/// Affected symbols the advisory names for this package
/// (`affected[].ecosystem_specific.imports[].symbols`, as Go advisories
/// give them), sorted and de-duplicated.
fn symbols_of(adv: &Value, eco: &str, name: &str) -> Vec<String> {
    let set: BTreeSet<String> = adv
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|e| entry_matches(e, eco, name))
        .filter_map(|e| e.pointer("/ecosystem_specific/imports"))
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|i| i.get("symbols").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| one_line(s, 200))
        .filter(|s| !s.is_empty())
        .collect();
    set.into_iter().take(MAX_SYMBOLS).collect()
}

fn build(adv: &Value, p: &Package, kind: &str, fixed: Vec<String>) -> Vulnerability {
    let id = str_of(adv, "id").to_string();
    let (severity, cvss) = severity_of(adv);
    Vulnerability {
        url: url_of(adv, &id),
        aliases: aliases_of(adv),
        summary: summary_of(adv),
        details: details_of(adv),
        symbols: symbols_of(adv, &p.ecosystem, &p.name),
        severity,
        cvss,
        package: p.name.clone(),
        ecosystem: p.ecosystem.clone(),
        version: p.version.clone(),
        fixed,
        manifest: p.manifest.clone(),
        direct: p.direct,
        dev: p.dev,
        match_kind: kind.to_string(),
        id,
    }
}

// ---- the audit result --------------------------------------------------------------------------

fn finish(
    packages: &[Package],
    source: String,
    mut vulns: Vec<Vulnerability>,
    notes: Vec<String>,
) -> AuditResult {
    vulns.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| {
                let sa = a.cvss.as_ref().map_or(0.0, |c| c.score);
                let sb = b.cvss.as_ref().map_or(0.0, |c| c.score);
                sb.partial_cmp(&sa).unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.manifest.cmp(&b.manifest))
    });
    vulns.dedup_by(|a, b| {
        a.id == b.id
            && a.ecosystem == b.ecosystem
            && a.package == b.package
            && a.version == b.version
            && a.manifest == b.manifest
    });
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for s in ["critical", "high", "medium", "low", "unknown"] {
        counts.insert(s.into(), 0);
    }
    for v in &vulns {
        *counts.entry(v.severity.clone()).or_insert(0) += 1;
    }
    let vulnerable: BTreeSet<(&str, &str, &str)> = vulns
        .iter()
        .map(|v| (v.ecosystem.as_str(), v.package.as_str(), v.version.as_str()))
        .collect();
    AuditResult {
        source,
        packages: packages.len(),
        checked: queryable(packages).len(),
        unpinned: packages.iter().filter(|p| !pinned(p)).count(),
        vulnerable_packages: vulnerable.len(),
        counts,
        vulnerabilities: vulns,
        notes,
    }
}

// ---- offline -----------------------------------------------------------------------------------

fn collect_files(p: &Path, out: &mut Vec<PathBuf>, depth: usize) -> Result<(), String> {
    let md = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {}", p.display(), e))?;
    if md.file_type().is_symlink() {
        return Ok(());
    }
    if md.is_dir() {
        if depth > 8 {
            return Ok(());
        }
        let mut es: Vec<_> = std::fs::read_dir(p)
            .map_err(|e| format!("{}: {}", p.display(), e))?
            .flatten()
            .map(|e| e.path())
            .collect();
        es.sort();
        for e in es {
            collect_files(&e, out, depth + 1)?;
        }
    } else if md.is_file() {
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "json" | "jsonl" | "ndjson") {
            out.push(p.to_path_buf());
        }
    }
    Ok(())
}

/// Advisories from the JSON in one file: an object, an array, `{"vulns": [...]}`, or one per line.
fn advisories_in(text: &str) -> Vec<Value> {
    let t = text.trim_start_matches('\u{feff}').trim();
    let mut out = Vec::new();
    let take = |v: Value, out: &mut Vec<Value>| match v {
        Value::Array(a) => out.extend(a),
        Value::Object(ref o) if o.contains_key("vulns") && !o.contains_key("id") => {
            if let Some(Value::Array(a)) = o.get("vulns") {
                out.extend(a.iter().cloned());
            }
        }
        other => out.push(other),
    };
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        take(v, &mut out);
    } else {
        for l in t.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(v) = serde_json::from_str::<Value>(l) {
                take(v, &mut out);
            }
        }
    }
    out.into_iter()
        .filter(|v| v.get("id").and_then(Value::as_str).is_some())
        .collect()
}

pub fn load_advisories(path: &Path) -> Result<(Vec<Value>, Vec<String>), String> {
    let md = std::fs::metadata(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut files = Vec::new();
    if md.is_dir() {
        collect_files(path, &mut files, 0)?;
    } else {
        files.push(path.to_path_buf());
    }
    let mut advs = Vec::new();
    let mut notes = Vec::new();
    let mut skipped = 0usize;
    for f in &files {
        let len = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        if len > MAX_FILE {
            notes.push(format!("{}: larger than 128 MB, skipped", f.display()));
            continue;
        }
        let text = String::from_utf8_lossy(
            &std::fs::read(f).map_err(|e| format!("{}: {}", f.display(), e))?,
        )
        .into_owned();
        let found = advisories_in(&text);
        if found.is_empty() {
            skipped += 1;
            if !md.is_dir() {
                return Err(format!(
                    "{}: no OSV advisories found (expected JSON with an `id`)",
                    f.display()
                ));
            }
        }
        advs.extend(found);
    }
    if skipped > 0 {
        notes.push(format!(
            "{} file(s) held no OSV advisory and were skipped",
            skipped
        ));
    }
    if advs.is_empty() {
        return Err(format!(
            "{}: no OSV advisories found (a file or folder of OSV JSON)",
            path.display()
        ));
    }
    Ok((advs, notes))
}

pub fn audit_offline(
    packages: &[Package],
    advisories: &[Value],
    mut notes: Vec<String>,
) -> AuditResult {
    // index: (ecosystem lower, normalised name) -> advisory positions
    let mut idx: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, a) in advisories.iter().enumerate() {
        if a.get("withdrawn").is_some() {
            continue;
        }
        for e in a
            .get("affected")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(p) = e.get("package") else { continue };
            let eco = str_of(p, "ecosystem");
            let key = (
                eco.to_ascii_lowercase(),
                normalize_name(eco, str_of(p, "name")),
            );
            let v = idx.entry(key).or_default();
            if v.last() != Some(&i) {
                v.push(i);
            }
        }
    }
    let mut vulns = Vec::new();
    let mut uncertain = 0usize;
    for p in packages.iter().filter(|p| pinned(p)) {
        let key = (
            p.ecosystem.to_ascii_lowercase(),
            normalize_name(&p.ecosystem, &p.name),
        );
        for &i in idx.get(&key).into_iter().flatten() {
            let adv = &advisories[i];
            match judge(adv, &p.ecosystem, &p.name, &p.version) {
                Verdict::Yes(k, f) => vulns.push(build(adv, p, k, f)),
                Verdict::Uncertain => {
                    uncertain += 1;
                    vulns.push(build(adv, p, "uncertain", Vec::new()));
                }
                Verdict::No => {}
            }
        }
    }
    if uncertain > 0 {
        notes.push(format!(
            "{} match(es) are uncertain: the version could not be compared with the advisory's ranges",
            uncertain
        ));
    }
    finish(packages, "advisories".into(), vulns, notes)
}

// ---- the OSV API -------------------------------------------------------------------------------

/// The body of one `querybatch` call. `tokens` carries a `page_token` per query when continuing.
pub fn batch_body(queries: &[(String, String, String)], tokens: &[Option<String>]) -> String {
    let qs: Vec<Value> = queries
        .iter()
        .enumerate()
        .map(|(i, (eco, name, version))| {
            let mut q = json!({
                "package": {"name": name, "ecosystem": eco},
                "version": version,
            });
            if let Some(Some(t)) = tokens.get(i) {
                q["page_token"] = json!(t);
            }
            q
        })
        .collect();
    json!({ "queries": qs }).to_string()
}

/// One query's answer: the advisory ids and a next-page token.
pub type BatchResult = (Vec<String>, Option<String>);

/// The answer of `querybatch`: per query, the advisory ids and a next-page token.
pub fn parse_batch(answer: &str, expected: usize) -> Result<Vec<BatchResult>, String> {
    let v: Value = serde_json::from_str(answer)
        .map_err(|e| format!("OSV answered with invalid JSON: {}", e))?;
    let results = v
        .get("results")
        .and_then(Value::as_array)
        .ok_or("OSV answered without `results`")?;
    if results.len() != expected {
        return Err(format!(
            "OSV answered {} result(s) for {} quer(ies)",
            results.len(),
            expected
        ));
    }
    Ok(results
        .iter()
        .map(|r| {
            let ids = r
                .get("vulns")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|x| x.get("id").and_then(Value::as_str))
                .filter(|id| valid_id(id))
                .map(str::to_string)
                .collect();
            let tok = r
                .get("next_page_token")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
                .map(str::to_string);
            (ids, tok)
        })
        .collect())
}

fn query_ids(
    queries: &[(String, String, String)],
    fetch: &Fetch,
) -> Result<Vec<Vec<String>>, String> {
    let mut ids: Vec<Vec<String>> = vec![Vec::new(); queries.len()];
    let mut todo: Vec<(usize, Option<String>)> = (0..queries.len()).map(|i| (i, None)).collect();
    let mut page = 0;
    while !todo.is_empty() && page < PAGES {
        let mut next = Vec::new();
        for chunk in todo.chunks(BATCH) {
            let qs: Vec<(String, String, String)> =
                chunk.iter().map(|(i, _)| queries[*i].clone()).collect();
            let toks: Vec<Option<String>> = chunk.iter().map(|(_, t)| t.clone()).collect();
            let body = batch_body(&qs, &toks);
            let answer = fetch("POST", &format!("{}/v1/querybatch", API), Some(&body))?;
            let parsed = parse_batch(&answer, chunk.len())?;
            for ((i, _), (found, tok)) in chunk.iter().zip(parsed) {
                ids[*i].extend(found);
                if let Some(t) = tok {
                    next.push((*i, Some(t)));
                }
            }
        }
        todo = next;
        page += 1;
    }
    Ok(ids)
}

/// Query the API (`fetch` does the HTTP) for the pinned packages.
pub fn audit_api(packages: &[Package], fetch: &Fetch) -> Result<AuditResult, String> {
    let queries = queryable(packages);
    let mut notes = Vec::new();
    let mut vulns = Vec::new();
    if !queries.is_empty() {
        let ids = query_ids(&queries, fetch)?;
        let mut distinct: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        for list in &ids {
            for id in list {
                if seen.insert(id.clone()) {
                    distinct.push(id.clone());
                }
            }
        }
        let fetched_ids: Vec<String> = distinct.iter().take(MAX_VULNS).cloned().collect();
        if distinct.len() > MAX_VULNS {
            notes.push(format!(
                "{} distinct advisories found; only the first {} were fetched in full, the rest are listed without details (severity unknown)",
                distinct.len(),
                MAX_VULNS
            ));
        }
        let details = fetch_details(&fetched_ids, fetch);
        let failed: Vec<&String> = details
            .iter()
            .filter(|(_, r)| r.is_err())
            .map(|(k, _)| k)
            .collect();
        if !failed.is_empty() {
            if failed.len() == fetched_ids.len() {
                let first = details
                    .values()
                    .find_map(|r| r.as_ref().err())
                    .cloned()
                    .unwrap_or_default();
                return Err(format!(
                    "could not read any advisory from api.osv.dev: {}",
                    first
                ));
            }
            notes.push(format!(
                "{} advisory(ies) could not be read and are listed without details: {}",
                failed.len(),
                failed
                    .iter()
                    .take(5)
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let by_pkg = {
            let mut m: BTreeMap<(&str, &str, &str), Vec<&Package>> = BTreeMap::new();
            for p in packages.iter().filter(|p| pinned(p)) {
                m.entry((p.ecosystem.as_str(), p.name.as_str(), p.version.as_str()))
                    .or_default()
                    .push(p);
            }
            m
        };
        for ((eco, name, version), found) in queries.iter().zip(&ids) {
            let Some(pkgs) = by_pkg.get(&(eco.as_str(), name.as_str(), version.as_str())) else {
                continue;
            };
            for id in found {
                let adv = match details.get(id) {
                    Some(Ok(a)) => a.clone(),
                    _ => json!({"id": id}),
                };
                if adv.get("withdrawn").is_some() {
                    continue;
                }
                for p in pkgs {
                    let (_, fixed) = fixed_for(&adv, eco, name, version);
                    vulns.push(build(&adv, p, "api", fixed));
                }
            }
        }
    }
    Ok(finish(packages, "osv".into(), vulns, notes))
}

/// Whether [`audit_api`] found more distinct advisories than it fetched in
/// full (more than [`MAX_VULNS`]): the rest are listed without details.
pub fn capped(r: &AuditResult) -> bool {
    r.notes
        .iter()
        .any(|n| n.contains("distinct advisories found; only the first"))
}

fn fetch_details(ids: &[String], fetch: &Fetch) -> BTreeMap<String, Result<Value, String>> {
    use std::sync::atomic::{AtomicUsize, Ordering as O};
    use std::sync::Mutex;
    let next = AtomicUsize::new(0);
    let out: Mutex<BTreeMap<String, Result<Value, String>>> = Mutex::new(BTreeMap::new());
    let workers = ids.len().clamp(1, 8);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let i = next.fetch_add(1, O::SeqCst);
                let Some(id) = ids.get(i) else { break };
                let r = fetch("GET", &format!("{}/v1/vulns/{}", API, id), None)
                    .and_then(|b| {
                        serde_json::from_str::<Value>(&b)
                            .map_err(|e| format!("invalid JSON: {}", e))
                    })
                    .and_then(|v| {
                        if v.get("id").and_then(Value::as_str).is_some() {
                            Ok(v)
                        } else {
                            Err("answer has no `id`".to_string())
                        }
                    });
                if let Ok(mut m) = out.lock() {
                    m.insert(id.clone(), r);
                }
            });
        }
    });
    out.into_inner().unwrap_or_default()
}

fn quote(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t")
    )
}

/// One HTTP call through `curl`: arguments only (no shell), the whole request
/// (URL, headers, body) as a curl config on stdin, and a timeout.
pub fn curl(method: &str, url: &str, body: Option<&str>) -> Result<String, String> {
    let mut cfg = String::from("silent\nshow-error\nconnect-timeout = 10\nmax-time = 60\n");
    cfg.push_str(&format!(
        "request = {}\nurl = {}\n",
        quote(method),
        quote(url)
    ));
    cfg.push_str("header = \"User-Agent: indra\"\n");
    if let Some(b) = body {
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        cfg.push_str(&format!("data-binary = {}\n", quote(b)));
    }
    cfg.push_str("write-out = \"\\n%{http_code}\"\n");
    let curl =
        crate::deck::config::which("curl").ok_or("curl is not installed (it is used for HTTPS)")?;
    let mut child = Command::new(curl)
        .args(["-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run curl: {}", e))?;
    if let Some(mut i) = child.stdin.take() {
        i.write_all(cfg.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", text.as_str()));
    let code: u16 = code.trim().parse().unwrap_or(0);
    if code == 0 {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    if !(200..300).contains(&code) {
        return Err(format!(
            "{} {} returned {}: {}",
            method,
            url,
            code,
            one_line(body, 200)
        ));
    }
    Ok(body.to_string())
}

/// Audit pinned packages against the chosen source.
pub fn audit(packages: &[Package], source: &Source) -> Result<AuditResult, String> {
    match source {
        Source::Osv => audit_api(packages, &|m, u, b| {
            curl(m, u, b).map_err(|e| {
                format!(
                    "cannot reach api.osv.dev ({}); check the network, or use --advisories PATH for an offline audit",
                    e
                )
            })
        }),
        Source::Advisories(p) => {
            let (advs, notes) = load_advisories(p)?;
            let mut r = audit_offline(packages, &advs, notes);
            r.source = format!("advisories:{}", p.display());
            Ok(r)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(eco: &str, name: &str, version: &str) -> Package {
        Package {
            ecosystem: eco.into(),
            name: name.into(),
            version: version.into(),
            direct: Some(true),
            dev: Some(false),
            manifest: "requirements.txt".into(),
        }
    }

    fn adv(events: Value, versions: Value) -> Value {
        json!({
            "id": "GHSA-test-0001", "aliases": ["GHSA-test-0001", "PYSEC-1", "CVE-2020-1"],
            "summary": "A bug",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "Jinja2"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}], "versions": versions}],
        })
    }

    fn judged(a: &Value, v: &str) -> Verdict {
        judge(a, "PyPI", "jinja2", v)
    }

    #[test]
    fn pypi_names_are_normalised() {
        assert_eq!(
            normalize_name("PyPI", "Foo_Bar.baz--Qux"),
            "foo-bar-baz-qux"
        );
        assert_eq!(normalize_name("PyPI", "jinja2"), "jinja2");
        assert_eq!(normalize_name("npm", "Foo_Bar"), "Foo_Bar");
        assert_eq!(
            normalize_name("NuGet", "Newtonsoft.JSON"),
            "newtonsoft.json"
        );
    }

    #[test]
    fn range_inside_at_fixed_before_introduced_and_last_affected() {
        let a = adv(
            json!([{"introduced": "2.0"}, {"fixed": "2.10.1"}]),
            json!([]),
        );
        assert_eq!(
            judged(&a, "2.4.1"),
            Verdict::Yes("range", vec!["2.10.1".into()])
        );
        assert_eq!(judged(&a, "2.10.1"), Verdict::No); // at the fixed version
        assert_eq!(
            judged(&a, "2.10.0"),
            Verdict::Yes("range", vec!["2.10.1".into()])
        );
        assert_eq!(judged(&a, "1.9"), Verdict::No); // before introduced
        assert_eq!(judged(&a, "3.0"), Verdict::No);
        let b = adv(
            json!([{"introduced": "0"}, {"last_affected": "2.4.1"}]),
            json!([]),
        );
        assert!(matches!(judged(&b, "2.4.1"), Verdict::Yes("range", _)));
        assert_eq!(judged(&b, "2.4.2"), Verdict::No);
        let c = adv(
            json!([{"introduced": "0"}, {"fixed": "1.0.0rc1"}]),
            json!([]),
        );
        assert!(matches!(judged(&c, "0.9"), Verdict::Yes(..)));
        assert_eq!(judged(&c, "1.0.0"), Verdict::No);
    }

    #[test]
    fn two_ranges_and_exact_versions() {
        let a = adv(
            json!([{"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"}, {"fixed": "2.5"}]),
            json!([]),
        );
        assert_eq!(judged(&a, "1.5"), Verdict::No);
        assert!(matches!(judged(&a, "2.4"), Verdict::Yes(..)));
        let b = adv(
            json!([{"introduced": "0"}, {"fixed": "1.0"}]),
            json!(["3.0.1"]),
        );
        assert!(matches!(judged(&b, "3.0.1"), Verdict::Yes("version", _)));
    }

    #[test]
    fn unplaceable_versions_are_uncertain_not_dropped() {
        let a = adv(json!([{"introduced": "0"}, {"fixed": "2.0"}]), json!([]));
        assert_eq!(judged(&a, "weird-build"), Verdict::Uncertain);
        let b = adv(
            json!([{"introduced": "0"}, {"fixed": "2.0-foo"}]),
            json!([]),
        );
        assert_eq!(judged(&b, "1.0"), Verdict::Uncertain);
        let git = json!({"id":"X-1","affected":[{"package":{"ecosystem":"PyPI","name":"jinja2"},
            "ranges":[{"type":"GIT","events":[{"introduced":"abc"}]}]}]});
        assert_eq!(judged(&git, "1.0"), Verdict::Uncertain);
        // the offline audit lists it with match "uncertain"
        let r = audit_offline(&[p("PyPI", "jinja2", "weird-build")], &[a], vec![]);
        assert_eq!(r.vulnerabilities.len(), 1);
        assert_eq!(r.vulnerabilities[0].match_kind, "uncertain");
        assert!(r.notes.iter().any(|n| n.contains("uncertain")));
    }

    #[test]
    fn other_packages_and_ecosystems_do_not_match() {
        let a = adv(json!([{"introduced": "0"}]), json!([]));
        assert_eq!(judge(&a, "PyPI", "flask", "1.0"), Verdict::No);
        assert_eq!(judge(&a, "npm", "jinja2", "1.0"), Verdict::No);
        assert!(matches!(
            judge(&a, "PyPI", "JINJA2", "1.0"),
            Verdict::Yes(..)
        ));
        assert!(matches!(
            judge(&a, "pypi", "jinja2", "1.0"),
            Verdict::Yes(..)
        ));
    }

    #[test]
    fn severity_prefers_a_cvss_vector_then_a_label_then_unknown() {
        let a = json!({"id":"A","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "database_specific":{"severity":"LOW"}});
        let (s, c) = severity_of(&a);
        assert_eq!(s, "critical");
        let c = c.unwrap();
        assert_eq!(c.score, 9.8);
        assert!(c.vector.starts_with("CVSS:3.1/"));
        let b = json!({"id":"B","database_specific":{"severity":"MODERATE"}});
        assert_eq!(severity_of(&b).0, "medium");
        let v4 = json!({"id":"C","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}]});
        assert_eq!(severity_of(&v4).0, "unknown");
        let bad = json!({"id":"D","severity":[{"type":"CVSS_V3","score":"nonsense"}]});
        assert_eq!(severity_of(&bad).0, "unknown");
    }

    #[test]
    fn offline_audit_fills_every_field() {
        let a = adv(json!([{"introduced": "0"}, {"fixed": "2.10.1"}]), json!([]));
        let mut a = a;
        a["references"] = json!([{"type": "WEB", "url": "http://insecure"}, {"type": "ADVISORY", "url": "https://example.org/a"}]);
        let pk = [
            p("PyPI", "jinja2", "2.4.1"),
            p("PyPI", "requests", "2.19.0"),
            p("PyPI", "unpinned", ""),
        ];
        let r = audit_offline(&pk, &[a], vec![]);
        assert_eq!(r.vulnerabilities.len(), 1);
        let v = &r.vulnerabilities[0];
        assert_eq!(v.id, "GHSA-test-0001");
        assert_eq!(v.aliases, vec!["CVE-2020-1", "PYSEC-1"]);
        assert_eq!(v.fixed, vec!["2.10.1"]);
        assert_eq!(v.url, "https://example.org/a");
        assert_eq!(v.match_kind, "range");
        assert_eq!(
            (r.packages, r.checked, r.unpinned, r.vulnerable_packages),
            (3, 2, 1, 1)
        );
    }

    #[test]
    fn advisories_load_from_array_lines_and_wrappers() {
        let one = r#"{"id":"A-1"}"#;
        assert_eq!(advisories_in(one).len(), 1);
        assert_eq!(
            advisories_in(r#"[{"id":"A-1"},{"id":"A-2"},{"x":1}]"#).len(),
            2
        );
        assert_eq!(
            advisories_in("{\"id\":\"A-1\"}\n\n{\"id\":\"A-2\"}\n").len(),
            2
        );
        assert_eq!(advisories_in(r#"{"vulns":[{"id":"A-1"}]}"#).len(), 1);
        assert_eq!(advisories_in("garbage").len(), 0);
    }

    #[test]
    fn request_body_has_the_osv_shape() {
        let q = vec![(
            "PyPI".to_string(),
            "jinja2".to_string(),
            "2.4.1".to_string(),
        )];
        let b: Value = serde_json::from_str(&batch_body(&q, &[None])).unwrap();
        assert_eq!(
            b,
            json!({"queries":[{"package":{"name":"jinja2","ecosystem":"PyPI"},"version":"2.4.1"}]})
        );
        let b: Value = serde_json::from_str(&batch_body(&q, &[Some("tok".into())])).unwrap();
        assert_eq!(b["queries"][0]["page_token"], "tok");
    }

    const BATCH_ANSWER: &str = r#"{"results":[{"vulns":[{"id":"GHSA-462w-v97r-4m45","modified":"2024-01-01T00:00:00Z"},{"id":"bad id/../x"}]},{},{"vulns":[{"id":"PYSEC-2019-133","modified":"2024-01-01T00:00:00Z"}],"next_page_token":"abc"}]}"#;
    const VULN: &str = r#"{"id":"GHSA-462w-v97r-4m45","aliases":["CVE-2019-10906"],"summary":"Jinja2 sandbox escape","database_specific":{"severity":"HIGH"},
        "affected":[{"package":{"name":"Jinja2","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.10.1"}]}]}],
        "references":[{"type":"ADVISORY","url":"https://nvd.nist.gov/vuln/detail/CVE-2019-10906"}]}"#;

    #[test]
    fn batch_answer_parser_keeps_valid_ids_and_tokens() {
        let r = parse_batch(BATCH_ANSWER, 3).unwrap();
        assert_eq!(r[0].0, vec!["GHSA-462w-v97r-4m45"]); // the id with a slash is dropped
        assert!(r[1].0.is_empty());
        assert_eq!(r[2].1.as_deref(), Some("abc"));
        assert!(parse_batch(BATCH_ANSWER, 2).is_err());
        assert!(parse_batch("<html>", 1).is_err());
    }

    #[test]
    fn api_audit_against_recorded_answers() {
        let calls = std::sync::Mutex::new(Vec::<String>::new());
        let fetch = |m: &str, u: &str, b: Option<&str>| -> Result<String, String> {
            calls.lock().unwrap().push(format!("{} {}", m, u));
            if u.ends_with("/v1/querybatch") {
                let body: Value = serde_json::from_str(b.unwrap()).unwrap();
                let n = body["queries"].as_array().unwrap().len();
                if body["queries"][0].get("page_token").is_some() {
                    return Ok(r#"{"results":[{}]}"#.to_string());
                }
                // one query: jinja2 (the list is sorted, so jinja2 is first)
                assert_eq!(n, 1);
                return Ok(r#"{"results":[{"vulns":[{"id":"GHSA-462w-v97r-4m45"}]}]}"#.to_string());
            }
            if u.ends_with("/v1/vulns/GHSA-462w-v97r-4m45") {
                return Ok(VULN.to_string());
            }
            Err(format!("unexpected {}", u))
        };
        let pk = [p("PyPI", "jinja2", "2.4.1"), p("PyPI", "flask", "")];
        let r = audit_api(&pk, &fetch).unwrap();
        assert_eq!(r.vulnerabilities.len(), 1);
        let v = &r.vulnerabilities[0];
        assert_eq!(
            (v.severity.as_str(), v.match_kind.as_str()),
            ("high", "api")
        );
        assert_eq!(v.fixed, vec!["2.10.1"]);
        assert_eq!(v.aliases, vec!["CVE-2019-10906"]);
        assert_eq!(r.unpinned, 1);
        let c = calls.lock().unwrap();
        assert_eq!(c.len(), 2);
        assert!(c[0].starts_with("POST https://api.osv.dev/v1/querybatch"));
        // a network failure is an error, not an empty result
        let down =
            |_: &str, _: &str, _: Option<&str>| -> Result<String, String> { Err("offline".into()) };
        assert!(audit_api(&pk, &down).is_err());
        // nothing pinned: no call at all
        let never = |_: &str, _: &str, _: Option<&str>| -> Result<String, String> {
            panic!("no call expected")
        };
        let r = audit_api(&[p("PyPI", "x", "")], &never).unwrap();
        assert!(r.vulnerabilities.is_empty());
        assert!(!capped(&r));
    }

    #[test]
    fn more_advisories_than_fetched_is_reported_as_capped() {
        let n = MAX_VULNS + 1;
        let fetch = |_: &str, u: &str, _: Option<&str>| -> Result<String, String> {
            if u.ends_with("/v1/querybatch") {
                let ids: Vec<Value> = (0..n).map(|i| json!({"id": format!("X-{}", i)})).collect();
                return Ok(json!({"results": [{"vulns": ids}]}).to_string());
            }
            let id = u.rsplit('/').next().unwrap_or("");
            Ok(json!({"id": id}).to_string())
        };
        let r = audit_api(&[p("npm", "a", "1.0.0")], &fetch).unwrap();
        assert!(capped(&r));
        assert_eq!(r.vulnerabilities.len(), n);
    }

    /// A Go advisory as api.osv.dev serves it (trimmed), with the affected
    /// symbols per imported package.
    const GO_VULN: &str = r#"{"id":"GO-2021-0113","aliases":["CVE-2020-28851","CVE-2020-28852","GHSA-5rcv-m4m3-hfh7"],
        "summary":"Out-of-bounds read in golang.org/x/text/language",
        "details":"Due to improper index calculation, an incorrectly formatted language tag can cause Parse to panic via an out of bounds read.\r\n\r\nIf Parse is used to process untrusted user inputs, this may be used as a vector for a denial of service attack.\u001b[31m",
        "affected":[{"package":{"name":"golang.org/x/text","ecosystem":"Go"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.3.7"}]}],
            "ecosystem_specific":{"imports":[
                {"path":"golang.org/x/text/language","symbols":["Parse","MatchStrings","MustParse","ParseAcceptLanguage"]},
                {"path":"golang.org/x/text/internal/language","symbols":["Parse","Tag.String\u0007"]}]}},
          {"package":{"name":"golang.org/x/net","ecosystem":"Go"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.1.0"}]}],
            "ecosystem_specific":{"imports":[{"path":"golang.org/x/net/html","symbols":["Render"]}]}}],
        "references":[{"type":"REPORT","url":"https://go.dev/issue/42536"}]}"#;

    #[test]
    fn details_and_symbols_come_from_the_advisory() {
        let a: Value = serde_json::from_str(GO_VULN).unwrap();
        let mut pk = p("Go", "golang.org/x/text", "v0.3.5");
        pk.manifest = "go.mod".into();
        let r = audit_offline(&[pk], std::slice::from_ref(&a), vec![]);
        assert_eq!(r.vulnerabilities.len(), 1);
        let v = &r.vulnerabilities[0];
        assert_eq!(
            v.details,
            "Due to improper index calculation, an incorrectly formatted language tag can cause Parse to panic via an out of bounds read.\n\nIf Parse is used to process untrusted user inputs, this may be used as a vector for a denial of service attack.[31m"
        );
        // Sorted, de-duplicated, control characters removed, only this module's.
        assert_eq!(
            v.symbols,
            vec![
                "MatchStrings",
                "MustParse",
                "Parse",
                "ParseAcceptLanguage",
                "Tag.String"
            ]
        );
        assert_eq!(symbols_of(&a, "Go", "golang.org/x/net"), vec!["Render"]);
        // In the JSON of `indra deps audit --json`.
        let j = serde_json::to_value(v).unwrap();
        assert_eq!(j["symbols"][0], "MatchStrings");
        assert!(j["details"].as_str().unwrap().starts_with("Due to"));
        // An advisory without them: an empty text and an empty list.
        let plain = adv(json!([{"introduced": "0"}]), json!([]));
        let r = audit_offline(&[p("PyPI", "jinja2", "1.0")], &[plain], vec![]);
        assert_eq!(r.vulnerabilities[0].details, "");
        assert!(r.vulnerabilities[0].symbols.is_empty());
        let j = serde_json::to_value(&r.vulnerabilities[0]).unwrap();
        assert_eq!(j["symbols"], json!([]));
        // Long details are cut at MAX_DETAILS characters, with a marker.
        let long = json!({"id": "X", "details": "\u{e9}".repeat(MAX_DETAILS + 10)});
        let d = details_of(&long);
        assert!(d.ends_with(CUT_MARKER));
        assert_eq!(d.chars().count(), MAX_DETAILS + CUT_MARKER.chars().count());
        let exact = json!({"id": "X", "details": "a".repeat(MAX_DETAILS)});
        assert_eq!(details_of(&exact).len(), MAX_DETAILS);
        // The text output of the CLI does not show them.
        let text = crate::deps::render_audit(&r);
        assert!(!text.contains("details") && !text.contains("symbols"));
    }

    #[test]
    fn curl_config_values_are_quoted() {
        assert_eq!(quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    }
}
