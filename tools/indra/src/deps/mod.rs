//! `indra deps`: an inventory of the packages a folder depends on, and the known
//! vulnerabilities among the pinned ones.
//!
//! The library surface (for the console as well as the CLI) is
//! [`inventory`] / [`scan`] and [`audit`]; the CLI below is a thin layer.
//! Dependency files are read, never executed; the only network use is
//! `audit` against the OSV API, and only package names and versions leave.

mod osv;
mod parse;
mod plan;
mod ver;

use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub use osv::{audit, capped, queryable, Source};
pub use plan::{upgrade_plan, Upgrade};

/// One package found in a dependency file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Package {
    /// OSV ecosystem name: npm, PyPI, Go, crates.io, RubyGems, Packagist, Maven, NuGet.
    pub ecosystem: String,
    pub name: String,
    /// Empty when the file does not pin an exact version.
    pub version: String,
    /// `None` when the file does not say.
    pub direct: Option<bool>,
    pub dev: Option<bool>,
    /// The file it came from, relative to the scanned folder, with `/` separators.
    pub manifest: String,
}

/// One dependency file that was read.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManifestInfo {
    pub path: String,
    pub kind: String,
    pub packages: usize,
    pub unpinned: usize,
}

/// What a folder holds: the files, the packages and what went wrong reading some.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inventory {
    pub dir: String,
    pub manifests: Vec<ManifestInfo>,
    pub packages: Vec<Package>,
    /// Packages per ecosystem.
    pub counts: BTreeMap<String, usize>,
    pub unpinned: usize,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CvssInfo {
    pub vector: String,
    pub score: f64,
}

/// One known vulnerability in one package (in one manifest).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vulnerability {
    pub id: String,
    /// CVE ids first.
    pub aliases: Vec<String>,
    pub summary: String,
    /// The advisory's `details` text, control characters other than line
    /// breaks removed, cut at 3000 characters (with a marker) when longer.
    #[serde(default)]
    pub details: String,
    /// Affected function or type names from the advisory
    /// (`affected[].ecosystem_specific.imports[].symbols`), sorted and
    /// de-duplicated; empty when it names none.
    #[serde(default)]
    pub symbols: Vec<String>,
    /// critical, high, medium, low or unknown.
    pub severity: String,
    pub cvss: Option<CvssInfo>,
    pub package: String,
    pub ecosystem: String,
    pub version: String,
    pub fixed: Vec<String>,
    pub manifest: String,
    pub direct: Option<bool>,
    pub dev: Option<bool>,
    pub url: String,
    /// How it was matched: `api` (OSV decided), `version` (listed exactly),
    /// `range`, or `uncertain` (the versions could not be compared).
    #[serde(rename = "match")]
    pub match_kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditResult {
    /// `osv` or `advisories:<path>`.
    pub source: String,
    /// Packages given in.
    pub packages: usize,
    /// Distinct ecosystem + name + version triples that were looked up.
    pub checked: usize,
    /// Packages without an exact version: not checked.
    pub unpinned: usize,
    pub vulnerable_packages: usize,
    /// Vulnerabilities per severity (all five keys always present).
    pub counts: BTreeMap<String, usize>,
    /// Sorted by severity, then score.
    pub vulnerabilities: Vec<Vulnerability>,
    pub notes: Vec<String>,
}

/// Rank of a severity label; unknown is lowest.
pub fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

impl AuditResult {
    /// Whether any vulnerability is at or above `min` (low, medium, high, critical).
    /// `unknown` severity never counts.
    pub fn at_or_above(&self, min: &str) -> bool {
        let m = severity_rank(min).max(1);
        self.vulnerabilities
            .iter()
            .any(|v| severity_rank(&v.severity) >= m)
    }
}

// ---- finding files -----------------------------------------------------------------------------

const SKIP_DIRS: [&str; 10] = [
    ".git",
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".security-harness",
];
const MAX_DEPTH: usize = 16;
const MAX_MANIFESTS: usize = 5000;
const MAX_FILE: u64 = 64 * 1024 * 1024;

type Parser = fn(&str, &Path) -> Result<Vec<Package>, String>;

fn parser_for(name: &str) -> Option<(&'static str, Parser)> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("requirements") && lower.ends_with(".txt") {
        return Some(("requirements.txt", parse::requirements));
    }
    Some(match name {
        "package-lock.json" => ("package-lock.json", parse::package_lock),
        "yarn.lock" => ("yarn.lock", parse::yarn_lock),
        "pnpm-lock.yaml" => ("pnpm-lock.yaml", parse::pnpm_lock),
        "poetry.lock" => ("poetry.lock", parse::poetry_lock),
        "Pipfile.lock" => ("Pipfile.lock", parse::pipfile_lock),
        "uv.lock" => ("uv.lock", parse::uv_lock),
        "go.mod" => ("go.mod", parse::go_mod),
        "go.sum" => ("go.sum", parse::go_sum),
        "Cargo.lock" => ("Cargo.lock", parse::cargo_lock),
        "Gemfile.lock" => ("Gemfile.lock", parse::gemfile_lock),
        "composer.lock" => ("composer.lock", parse::composer_lock),
        "pom.xml" => ("pom.xml", parse::pom_xml),
        "gradle.lockfile" => ("gradle.lockfile", parse::gradle_lockfile),
        "packages.lock.json" => ("packages.lock.json", parse::packages_lock_json),
        _ => return None,
    })
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > MAX_DEPTH || out.len() >= MAX_MANIFESTS {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                walk(&e.path(), depth + 1, out);
            }
        } else if ft.is_file() && parser_for(&name).is_some() {
            out.push(e.path());
        }
    }
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("/")
}

/// Merge duplicates in one manifest: the same package at several paths.
fn dedupe(v: Vec<Package>) -> Vec<Package> {
    let mut m: BTreeMap<(String, String, String), Package> = BTreeMap::new();
    for p in v {
        let k = (p.ecosystem.clone(), p.name.clone(), p.version.clone());
        match m.get_mut(&k) {
            Some(e) => {
                e.direct = merge(e.direct, p.direct, true);
                e.dev = merge(e.dev, p.dev, false);
            }
            None => {
                m.insert(k, p);
            }
        }
    }
    m.into_values().collect()
}

/// Merge two flags. `any`: true wins (direct); otherwise false wins (dev only if all are dev).
fn merge(a: Option<bool>, b: Option<bool>, any: bool) -> Option<bool> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if any { x || y } else { x && y }),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Find and read the dependency files under `dir`.
pub fn scan(dir: &Path) -> Result<Inventory, String> {
    let md = std::fs::metadata(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    if !md.is_dir() {
        return Err(format!("{} is not a folder", dir.display()));
    }
    let mut files = Vec::new();
    walk(dir, 0, &mut files);
    let mut inv = Inventory {
        dir: dir.display().to_string(),
        manifests: Vec::new(),
        packages: Vec::new(),
        counts: BTreeMap::new(),
        unpinned: 0,
        notes: Vec::new(),
    };
    if files.len() >= MAX_MANIFESTS {
        inv.notes
            .push(format!("stopped after {} dependency files", MAX_MANIFESTS));
    }
    // A go.sum beside a go.mod adds nothing the go.mod does not say (it also keeps old versions).
    let with_mod: Vec<PathBuf> = files
        .iter()
        .filter(|f| f.file_name().is_some_and(|n| n == "go.mod"))
        .map(|f| f.parent().map(Path::to_path_buf).unwrap_or_default())
        .collect();
    for f in files {
        let name = f
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let parent = f.parent().unwrap_or(dir).to_path_buf();
        if name == "go.sum" && with_mod.contains(&parent) {
            continue;
        }
        let Some((kind, parser)) = parser_for(&name) else {
            continue;
        };
        let path = rel(dir, &f);
        let len = std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
        if len > MAX_FILE {
            inv.notes
                .push(format!("{}: larger than 64 MB, skipped", path));
            continue;
        }
        let bytes = match std::fs::read(&f) {
            Ok(b) => b,
            Err(e) => {
                inv.notes.push(format!("{}: {}", path, e));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let text = text.trim_start_matches('\u{feff}');
        match parser(text, &parent) {
            Ok(pk) => {
                let mut pk = dedupe(pk);
                for p in &mut pk {
                    p.manifest = path.clone();
                }
                inv.manifests.push(ManifestInfo {
                    path: path.clone(),
                    kind: kind.to_string(),
                    packages: pk.len(),
                    unpinned: pk.iter().filter(|p| p.version.is_empty()).count(),
                });
                inv.packages.extend(pk);
            }
            Err(e) => inv
                .notes
                .push(format!("{}: could not be read ({})", path, e)),
        }
    }
    inv.manifests.sort_by(|a, b| a.path.cmp(&b.path));
    inv.packages.sort_by(|a, b| {
        (&a.manifest, &a.name, &a.version).cmp(&(&b.manifest, &b.name, &b.version))
    });
    for p in &inv.packages {
        *inv.counts.entry(p.ecosystem.clone()).or_insert(0) += 1;
    }
    inv.unpinned = inv.packages.iter().filter(|p| p.version.is_empty()).count();
    Ok(inv)
}

/// The dependency files [`scan`] reads, as a person would name them (14 kinds).
pub const FILE_KINDS: [&str; 14] = [
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements*.txt",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "go.mod",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
    "pom.xml",
    "gradle.lockfile",
    "packages.lock.json",
];

/// [`audit`] of what [`scan`] found under `dir`, with the scan's notes first,
/// exactly as `indra deps audit <dir> --json` reports it.
pub fn audit_scanned(inv: &Inventory, dir: &Path, source: &Source) -> Result<AuditResult, String> {
    let mut r = audit(&inv.packages, source)?;
    r.notes.splice(0..0, inv.notes.iter().cloned());
    if inv.manifests.is_empty() {
        r.notes.push(format!(
            "no dependency files found under {}",
            clean(&dir.display().to_string())
        ));
    }
    Ok(r)
}

/// The packages under `dir` (the console's entry point; see [`scan`] for the files and notes).
#[allow(dead_code)] // the library entry point for the console, which calls it later
pub fn inventory(dir: &Path) -> Vec<Package> {
    scan(dir).map(|i| i.packages).unwrap_or_default()
}

// ---- CLI ---------------------------------------------------------------------------------------

#[derive(Args)]
pub struct DepsArgs {
    #[command(subcommand)]
    cmd: DepsCmd,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum FailOn {
    Low,
    Medium,
    High,
    Critical,
}

impl FailOn {
    fn name(self) -> &'static str {
        match self {
            FailOn::Low => "low",
            FailOn::Medium => "medium",
            FailOn::High => "high",
            FailOn::Critical => "critical",
        }
    }
}

#[derive(Subcommand)]
pub enum DepsCmd {
    /// List the packages a folder depends on, from its lock and manifest files
    #[command(
        after_help = "Reads package-lock.json (v1-v3), yarn.lock, pnpm-lock.yaml, requirements*.txt, poetry.lock, Pipfile.lock, uv.lock, go.mod (go.sum only when no go.mod is beside it), Cargo.lock, Gemfile.lock, composer.lock, pom.xml (literal versions only), gradle.lockfile and packages.lock.json. Skips .git, node_modules, vendor, target, dist, build, .venv, venv, __pycache__ and .security-harness. Only exact versions are pinned; the rest are listed with no version. Files are read, never run."
    )]
    List {
        /// The folder to look in
        dir: PathBuf,
        /// As JSON
        #[arg(long)]
        json: bool,
    },
    /// Known vulnerabilities (OSV) in the pinned packages of a folder
    #[command(
        after_help = "Default: asks the OSV API (api.osv.dev) through curl; only package names and versions are sent, and the count is printed on stderr first. With --advisories PATH nothing leaves this machine: PATH is a file or folder of OSV-format JSON (one advisory per file, a JSON array, or one per line) and packages are matched by ecosystem and name, then exact versions, then ranges; a match that cannot be decided is shown as `uncertain`. Severity comes from the advisory's CVSS v3 vector, else its own label, else `unknown`. --fail-on exits 1 when a vulnerability is at or above that severity. Nothing is written unless --out is given."
    )]
    Audit {
        /// The folder to look in
        dir: PathBuf,
        /// Offline: a file or folder of OSV advisories (JSON) instead of the OSV API
        #[arg(long, value_name = "PATH")]
        advisories: Option<PathBuf>,
        /// As JSON
        #[arg(long)]
        json: bool,
        /// Also write the result as JSON to this file
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Exit 1 when a vulnerability is at or above this severity
        #[arg(long, value_enum, value_name = "SEVERITY")]
        fail_on: Option<FailOn>,
    },
}

/// Text from files and the network, with terminal control characters made harmless.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn tri(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "-",
    }
}

fn table(rows: &[Vec<String>], out: &mut String) {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut w = vec![0usize; cols];
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    for r in rows {
        let mut line = String::new();
        for (i, c) in r.iter().enumerate() {
            line.push_str(c);
            if i + 1 < r.len() {
                line.push_str(&" ".repeat(w[i] - c.chars().count() + 2));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
}

pub fn render_list(inv: &Inventory) -> String {
    let mut s = String::new();
    if inv.manifests.is_empty() {
        s.push_str("No dependency files found.\n");
    }
    for m in &inv.manifests {
        s.push_str(&format!(
            "{}  ({}, {} package{}{})\n",
            clean(&m.path),
            m.kind,
            m.packages,
            if m.packages == 1 { "" } else { "s" },
            if m.unpinned > 0 {
                format!(", {} unpinned", m.unpinned)
            } else {
                String::new()
            }
        ));
        let mut rows = vec![vec![
            "  ECOSYSTEM".to_string(),
            "NAME".into(),
            "VERSION".into(),
            "DIRECT".into(),
            "DEV".into(),
        ]];
        for p in inv.packages.iter().filter(|p| p.manifest == m.path) {
            rows.push(vec![
                format!("  {}", p.ecosystem),
                clean(&p.name),
                if p.version.is_empty() {
                    "(unpinned)".into()
                } else {
                    clean(&p.version)
                },
                tri(p.direct).into(),
                tri(p.dev).into(),
            ]);
        }
        table(&rows, &mut s);
        s.push('\n');
    }
    for n in &inv.notes {
        s.push_str(&format!("note: {}\n", clean(n)));
    }
    if !inv.counts.is_empty() {
        let parts: Vec<String> = inv
            .counts
            .iter()
            .map(|(k, v)| format!("{} {}", v, k))
            .collect();
        s.push_str(&format!(
            "{} package(s): {}; {} unpinned\n",
            inv.packages.len(),
            parts.join(", "),
            inv.unpinned
        ));
    }
    s
}

pub fn render_audit(r: &AuditResult) -> String {
    let mut s = String::new();
    if !r.vulnerabilities.is_empty() {
        let mut rows = vec![vec![
            "SEVERITY".to_string(),
            "ID".into(),
            "PACKAGE".into(),
            "VERSION".into(),
            "FIXED".into(),
            "DIRECT".into(),
            "MATCH".into(),
            "MANIFEST".into(),
        ]];
        for v in &r.vulnerabilities {
            let cve = v.aliases.iter().find(|a| a.starts_with("CVE-"));
            let id = match cve {
                Some(c) => format!("{} ({})", clean(&v.id), clean(c)),
                None => clean(&v.id),
            };
            rows.push(vec![
                match &v.cvss {
                    Some(c) => format!("{} {:.1}", v.severity, c.score),
                    None => v.severity.clone(),
                },
                id,
                format!("{}:{}", v.ecosystem, clean(&v.package)),
                clean(&v.version),
                if v.fixed.is_empty() {
                    "-".into()
                } else {
                    clean(&v.fixed.join(", "))
                },
                tri(v.direct).into(),
                v.match_kind.clone(),
                clean(&v.manifest),
            ]);
        }
        table(&rows, &mut s);
        s.push('\n');
    }
    for n in &r.notes {
        s.push_str(&format!("note: {}\n", clean(n)));
    }
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    s.push_str(&format!(
        "{} vulnerabilit{} in {} package{}: {} critical, {} high, {} medium, {} low, {} unknown\n",
        r.vulnerabilities.len(),
        if r.vulnerabilities.len() == 1 {
            "y"
        } else {
            "ies"
        },
        r.vulnerable_packages,
        if r.vulnerable_packages == 1 { "" } else { "s" },
        c("critical"),
        c("high"),
        c("medium"),
        c("low"),
        c("unknown"),
    ));
    s.push_str(&format!(
        "{} package version(s) checked ({}); {} package(s) unpinned and not checked\n",
        r.checked,
        clean(&r.source),
        r.unpinned
    ));
    s
}

fn to_json<T: Serialize>(v: &T) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

pub fn run(a: DepsArgs) -> Result<ExitCode, String> {
    match a.cmd {
        DepsCmd::List { dir, json } => {
            let inv = scan(&dir)?;
            if json {
                println!("{}", to_json(&inv));
            } else {
                print!("{}", render_list(&inv));
            }
            Ok(ExitCode::SUCCESS)
        }
        DepsCmd::Audit {
            dir,
            advisories,
            json,
            out,
            fail_on,
        } => {
            let inv = scan(&dir)?;
            let source = match advisories {
                Some(p) => Source::Advisories(p),
                None => {
                    let n = queryable(&inv.packages).len();
                    if n > 0 {
                        eprintln!("sending {} package names and versions to api.osv.dev", n);
                    }
                    Source::Osv
                }
            };
            let r = audit_scanned(&inv, &dir, &source)?;
            if let Some(f) = &out {
                if let Some(parent) = f.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("{}: {}", parent.display(), e))?;
                }
                std::fs::write(f, to_json(&r) + "\n")
                    .map_err(|e| format!("{}: {}", f.display(), e))?;
            }
            if json {
                println!("{}", to_json(&r));
            } else {
                print!("{}", render_audit(&r));
            }
            if fail_on.is_some_and(|f| r.at_or_above(f.name())) {
                return Ok(ExitCode::FAILURE);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(sev: &str) -> Vulnerability {
        Vulnerability {
            id: "X-1".into(),
            aliases: vec![],
            summary: String::new(),
            details: String::new(),
            symbols: vec![],
            severity: sev.into(),
            cvss: None,
            package: "p".into(),
            ecosystem: "npm".into(),
            version: "1".into(),
            fixed: vec![],
            manifest: "m".into(),
            direct: None,
            dev: None,
            url: String::new(),
            match_kind: "api".into(),
        }
    }

    fn result(sevs: &[&str]) -> AuditResult {
        AuditResult {
            source: "osv".into(),
            packages: 1,
            checked: 1,
            unpinned: 0,
            vulnerable_packages: 1,
            counts: BTreeMap::new(),
            vulnerabilities: sevs.iter().map(|s| vuln(s)).collect(),
            notes: vec![],
        }
    }

    #[test]
    fn fail_on_threshold() {
        let r = result(&["medium", "unknown"]);
        assert!(r.at_or_above("low"));
        assert!(r.at_or_above("medium"));
        assert!(!r.at_or_above("high"));
        assert!(!result(&["unknown"]).at_or_above("low"));
        assert!(result(&["critical"]).at_or_above("critical"));
        assert!(!result(&[]).at_or_above("low"));
    }

    #[test]
    fn scan_finds_files_skips_folders_and_reports_bad_ones() {
        let d = std::env::temp_dir().join(format!("indra-deps-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["app", "node_modules/x", "vendor", ".git", "target"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        std::fs::write(d.join("app/requirements.txt"), "jinja2==2.4.1\nflask>=1\n").unwrap();
        std::fs::write(d.join("app/requirements-dev.txt"), "pytest==7.0.0\n").unwrap();
        std::fs::write(d.join("node_modules/x/package-lock.json"), "{}").unwrap();
        std::fs::write(d.join("vendor/go.mod"), "require a.b/c v1.0.0\n").unwrap();
        std::fs::write(d.join("target/Cargo.lock"), "").unwrap();
        std::fs::write(d.join("Cargo.lock"), "this is [not toml").unwrap();
        std::fs::write(d.join("go.mod"), "require a.b/c v1.0.0\n").unwrap();
        std::fs::write(d.join("go.sum"), "a.b/c v0.9.0 h1:x\n").unwrap();
        let inv = scan(&d).unwrap();
        let paths: Vec<&str> = inv.manifests.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["app/requirements-dev.txt", "app/requirements.txt", "go.mod"]
        );
        assert_eq!(inv.packages.len(), 4);
        assert_eq!(inv.unpinned, 1);
        assert_eq!(inv.counts["PyPI"], 3);
        assert_eq!(inv.counts["Go"], 1);
        assert!(inv.notes.iter().any(|n| n.starts_with("Cargo.lock")));
        assert_eq!(inventory(&d).len(), 4);
        assert!(scan(&d.join("missing")).is_err());
        let text = render_list(&inv);
        assert!(text.contains("(unpinned)"));
        assert!(text.contains("4 package(s)"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn json_shape_of_a_vulnerability_names_match() {
        let v = serde_json::to_value(vuln("high")).unwrap();
        assert_eq!(v["match"], "api");
        assert!(v.get("match_kind").is_none());
    }

    #[test]
    fn every_file_kind_has_a_parser() {
        for k in FILE_KINDS {
            let name = k.replace('*', "-dev");
            assert!(parser_for(&name).is_some(), "{}", k);
        }
        // go.sum is read only without a go.mod beside it, so it is not a kind of its own.
        assert!(!FILE_KINDS.contains(&"go.sum"));
    }

    #[test]
    fn audit_scanned_matches_the_cli_notes() {
        let d = std::env::temp_dir().join(format!("indra-deps-scanned-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("adv.json"),
            r#"{"id":"X-1","affected":[{"package":{"ecosystem":"PyPI","name":"a"},"versions":["1.0"]}]}"#,
        )
        .unwrap();
        let inv = scan(&d).unwrap();
        let r = audit_scanned(&inv, &d, &Source::Advisories(d.join("adv.json"))).unwrap();
        assert!(r
            .notes
            .iter()
            .any(|n| n.starts_with("no dependency files found")));
        std::fs::write(d.join("requirements.txt"), "a==1.0\n").unwrap();
        let inv = scan(&d).unwrap();
        let r = audit_scanned(&inv, &d, &Source::Advisories(d.join("adv.json"))).unwrap();
        assert_eq!(r.vulnerabilities.len(), 1);
        assert!(r.notes.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn printed_text_has_no_control_characters() {
        assert_eq!(clean("a\u{1b}[31mb\n"), "a?[31mb?");
    }
}
