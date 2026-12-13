//! `indra detect`: Sigma detection rules as code.
//!
//! - `lint` checks rules: required fields, the condition, modifiers, ATT&CK
//!   tags, false positives, fixtures.
//! - `test` runs each rule against its fixtures (`X.match.jsonl` must all
//!   fire it, `X.nomatch.jsonl` must not), or over a log sample (`--events`)
//!   to estimate its noise.
//! - `convert` prints a Lucene or Splunk query for a rule (untested: a
//!   defender checks it before use).
//! - `backtest` counts what rules would have matched on a configured data
//!   source, read-only (`deck::siem::search`, or the matcher over a files
//!   source).
//! - `coverage` summarises the rules' ATT&CK tags, checks a wanted list and
//!   writes an ATT&CK Navigator layer.
//!
//! The matcher follows the Sigma specification for what it supports and
//! says so by name for what it does not (aggregations, `timeframe`,
//! correlation aliases and nested correlations, multi-document files, and modifiers such as
//! `fieldref`, `expand`, `utf16` and `wide`). Rule files and events are data:
//! nothing in them is run.

use clap::{Args, Subcommand};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::deck::correlate;

// ---- the command line ---------------------------------------------------------------

#[derive(Args)]
#[command(
    after_help = "Fixtures sit next to each rule: for rule.yml, rule.match.jsonl holds events (one JSON object per line) that must fire it and rule.nomatch.jsonl near misses that must not. Blank lines and lines starting with # are skipped.\n\nA field map (--map FILE, TOML) renames Sigma fields to your data's:\n\n  [fields]\n  CommandLine = \"process.command_line\"\n  Image = \"process.executable\"\n\nThresholds are correlation rules (event_count, value_count, temporal, temporal_ordered; see src/deck/correlate.rs): a rule file with a correlation: map, base rules found among the paths given, fixtures X.match.jsonl and X.nomatch.jsonl as one event sequence each.\n\nUnsupported by design: aggregations in a condition (| count() ...) and timeframe (use a correlation rule), correlation aliases, nested correlations, multi-document files without a correlation rule, and the modifiers fieldref, expand, utf16*, wide."
)]
pub struct DetectArgs {
    #[command(subcommand)]
    cmd: DetectCmd,
}

#[derive(Subcommand)]
pub enum DetectCmd {
    /// Check rules: required fields, condition, modifiers, ATT&CK tags, fixtures (exit 1 on an error)
    Lint {
        /// Rule files, or folders searched for *.yml and *.yaml
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Exit 1 on warnings too
        #[arg(long)]
        strict: bool,
        /// Output: text, json, github (workflow commands) or junit (XML)
        #[arg(long, value_parser = ["text", "json", "github", "junit"], conflicts_with = "json")]
        format: Option<String>,
        /// Same as --format json
        #[arg(long)]
        json: bool,
    },
    /// Run rules against their fixtures, or over a log sample (--events) for a noise estimate
    Test {
        /// Rule files, or folders searched for *.yml and *.yaml
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Events to run every rule over: JSON lines or one JSON array (- for stdin)
        #[arg(long, value_name = "FILE")]
        events: Option<String>,
        /// Field map: a TOML file (SigmaField = "event.field") or a built-in name (ecs, wazuh: see `indra detect maps`)
        #[arg(long, value_name = "FILE|NAME")]
        map: Option<PathBuf>,
        /// A rule without fixtures fails
        #[arg(long)]
        strict: bool,
        /// Output: text, json, github (workflow commands) or junit (XML)
        #[arg(long, value_parser = ["text", "json", "github", "junit"], conflicts_with = "json")]
        format: Option<String>,
        /// Same as --format json
        #[arg(long)]
        json: bool,
    },
    /// Print a rule as a Lucene or Splunk query (untested: check it before use)
    Convert {
        /// The rule file
        rule: PathBuf,
        /// lucene (Elastic, OpenSearch, Wazuh indexer query_string) or splunk (SPL)
        #[arg(long, value_parser = ["lucene", "splunk"])]
        to: String,
        /// Field map: a TOML file (SigmaField = "event.field") or a built-in name (ecs, wazuh: see `indra detect maps`)
        #[arg(long, value_name = "FILE|NAME")]
        map: Option<PathBuf>,
    },
    /// Count what rules would have matched on a configured data source (read-only)
    Backtest {
        /// Rule files, or folders searched for *.yml and *.yaml
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// The data source: a [[tool]] of kind elastic, opensearch, wazuh or files (splunk: prints the SPL to run there)
        #[arg(long)]
        source: String,
        /// Start: Unix seconds or 15m, 24h, 7d ago
        #[arg(long, default_value = "7d")]
        since: String,
        /// End (default now)
        #[arg(long)]
        until: Option<String>,
        /// Field map: a TOML file (SigmaField = "event.field") or a built-in name (ecs, wazuh: see `indra detect maps`)
        #[arg(long, value_name = "FILE|NAME")]
        map: Option<PathBuf>,
        /// At most this many events per rule from a search source (at most 2000)
        #[arg(long, default_value_t = 500)]
        limit: usize,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
        /// Config file (default: ./indra.toml, then ~/.config/indra/indra.toml)
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// ATT&CK coverage from the rules' tags; --want checks a list, --navigator writes a layer
    Coverage {
        /// Rule files, or folders searched for *.yml and *.yaml
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Techniques you want covered (repeatable or comma-separated, e.g. T1059,T1110.001)
        #[arg(long, value_delimiter = ',')]
        want: Vec<String>,
        /// Write an ATT&CK Navigator layer (JSON) to this file
        #[arg(long, value_name = "FILE")]
        navigator: Option<PathBuf>,
        /// An engagement's detection check (engagements/<id>/detections.json): the techniques its alerts named count as seen by the SIEM; reports those with no rule here (repeatable)
        #[arg(long, value_name = "FILE")]
        detections: Vec<PathBuf>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Start a new rule: writes <DIR>/<slug>.yml and .match.jsonl and .nomatch.jsonl fixtures
    New {
        /// Folder to write into (created if missing)
        dir: PathBuf,
        /// The rule's title (the file name is made from it)
        #[arg(long)]
        title: String,
        /// Log source as key=value pairs (category, product, service)
        #[arg(long, default_value = "category=process_creation,product=windows")]
        logsource: String,
        /// ATT&CK technique for the tags (repeatable or comma-separated, e.g. T1059.001)
        #[arg(long, value_delimiter = ',')]
        technique: Vec<String>,
        /// informational, low, medium, high or critical
        #[arg(long, default_value = "medium")]
        level: String,
    },
    /// List the built-in field maps, or print one as TOML to copy and extend
    Maps {
        /// ecs or wazuh (omit to list them)
        name: Option<String>,
    },
}

pub fn run(a: DetectArgs) -> Result<ExitCode, String> {
    match a.cmd {
        DetectCmd::Lint {
            paths,
            strict,
            format,
            json,
        } => run_lint(&paths, strict, pick_format(format.as_deref(), json)),
        DetectCmd::Test {
            paths,
            events,
            map,
            strict,
            format,
            json,
        } => {
            let map = load_map(map.as_deref())?;
            let fmt = pick_format(format.as_deref(), json);
            match events {
                Some(f) => run_events(&paths, &f, &map, fmt),
                None => run_fixtures(&paths, &map, strict, fmt),
            }
        }
        DetectCmd::Convert { rule, to, map } => {
            let map = load_map(map.as_deref())?;
            let target = if to == "splunk" {
                Target::Splunk
            } else {
                Target::Lucene
            };
            run_convert(&rule, target, &map)
        }
        DetectCmd::Backtest {
            paths,
            source,
            since,
            until,
            map,
            limit,
            json,
            config,
        } => {
            let map = load_map(map.as_deref())?;
            run_backtest(BacktestOpts {
                paths,
                source,
                since,
                until,
                map,
                limit,
                json,
                config,
            })
        }
        DetectCmd::Coverage {
            paths,
            want,
            navigator,
            detections,
            json,
        } => run_coverage(&paths, &want, navigator.as_deref(), &detections, json),
        DetectCmd::New {
            dir,
            title,
            logsource,
            technique,
            level,
        } => run_new(&dir, &title, &logsource, &technique, &level),
        DetectCmd::Maps { name } => run_maps(name.as_deref()),
    }
}

// ---- reading rules ------------------------------------------------------------------

/// Sigma field name -> the data's field name.
pub type FieldMap = HashMap<String, String>;

fn load_map(p: Option<&Path>) -> Result<FieldMap, String> {
    let Some(p) = p else {
        return Ok(FieldMap::new());
    };
    // A path that exists wins over a built-in name.
    if !p.exists() {
        if let Some(m) = p.to_str().and_then(builtin_map) {
            return Ok(m);
        }
        if p.components().count() == 1 && p.extension().is_none() {
            return Err(format!(
                "{}: no such field map file, and no built-in map of that name (built-in: {})",
                p.display(),
                BUILTIN_MAPS
                    .iter()
                    .map(|m| m.0)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    let text =
        std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {}", p.display(), e))?;
    parse_map(&text).map_err(|e| format!("{}: {}", p.display(), e))
}

fn parse_map(text: &str) -> Result<FieldMap, String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    let Some(t) = v.get("fields").and_then(|f| f.as_table()) else {
        return Err("a field map needs a [fields] table (SigmaField = \"event.field\")".into());
    };
    let mut out = FieldMap::new();
    for (k, v) in t {
        let s = v
            .as_str()
            .ok_or_else(|| format!("fields.{} must be a string", k))?;
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

/// Rule files: the files given, and *.yml / *.yaml under the folders given
/// (hidden entries skipped), sorted and without repeats.
fn rule_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.starts_with('.') {
                continue;
            }
            if p.is_dir() {
                walk(&p, out);
            } else if p
                .extension()
                .map(|e| e == "yml" || e == "yaml")
                .unwrap_or(false)
            {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            walk(p, &mut out);
        } else if p.is_file() {
            out.push(p.clone());
        } else {
            return Err(format!("{}: no such file or folder", p.display()));
        }
    }
    let mut seen = BTreeSet::new();
    out.retain(|p| seen.insert(p.clone()));
    if out.is_empty() {
        return Err("no rule files (*.yml, *.yaml) found".into());
    }
    Ok(out)
}

/// A file's YAML documents (empty ones dropped).
pub(crate) fn parse_yaml(text: &str) -> Result<Vec<Value>, String> {
    use serde::Deserialize;
    let mut out = Vec::new();
    for doc in serde_yaml_ng::Deserializer::from_str(text) {
        let v = Value::deserialize(doc).map_err(|e| e.to_string())?;
        if !v.is_null() {
            out.push(v);
        }
    }
    Ok(out)
}

// ---- values: wildcards, escapes and modifiers -----------------------------------------

/// One element of a Sigma string value.
#[derive(Debug, Clone, PartialEq)]
enum Atom {
    Lit(char),
    /// `*`
    Many,
    /// `?`
    One,
}

/// A plain value: `*` and `?` are wildcards; `\*`, `\?` and `\\` are the
/// characters themselves; any other backslash is a backslash.
fn atoms_of(s: &str) -> Vec<Atom> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.peek() {
                Some(&n) if n == '*' || n == '?' || n == '\\' => {
                    out.push(Atom::Lit(n));
                    it.next();
                }
                _ => out.push(Atom::Lit('\\')),
            },
            '*' => out.push(Atom::Many),
            '?' => out.push(Atom::One),
            c => out.push(Atom::Lit(c)),
        }
    }
    out
}

fn literal(s: &str) -> Vec<Atom> {
    s.chars().map(Atom::Lit).collect()
}

fn is_wild(a: &Atom) -> bool {
    !matches!(a, Atom::Lit(_))
}

fn lit_text(a: &[Atom]) -> String {
    a.iter()
        .map(|x| match x {
            Atom::Lit(c) => *c,
            Atom::Many => '*',
            Atom::One => '?',
        })
        .collect()
}

fn atoms_regex(a: &[Atom], cased: bool) -> Result<Regex, String> {
    let mut s = String::from(if cased { "(?s)^" } else { "(?si)^" });
    for x in a {
        match x {
            Atom::Lit(c) => s.push_str(&regex::escape(&c.to_string())),
            Atom::Many => s.push_str(".*"),
            Atom::One => s.push('.'),
        }
    }
    s.push('$');
    Regex::new(&s).map_err(|e| e.to_string())
}

/// What `|windash` puts in place of a `-` or `/` that starts a word: the
/// hyphen, the slash, the en dash, the em dash and the horizontal bar
/// (written as escapes so this file stays ASCII).
const DASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];

/// `|windash`: every combination of dashes for each `-` or `/` that is not
/// after a word character and is before one (Sigma's `\B[-/]\b`).
fn windash(a: &[Atom]) -> Result<Vec<Vec<Atom>>, String> {
    let word =
        |x: Option<&Atom>| matches!(x, Some(Atom::Lit(c)) if c.is_alphanumeric() || *c == '_');
    let pos: Vec<usize> = (0..a.len())
        .filter(|&i| {
            matches!(a[i], Atom::Lit('-') | Atom::Lit('/'))
                && !word(i.checked_sub(1).and_then(|j| a.get(j)))
                && word(a.get(i + 1))
        })
        .collect();
    if pos.len() > 4 {
        return Err("|windash takes at most 4 dashed options in one value".into());
    }
    let mut out = vec![a.to_vec()];
    for &p in &pos {
        out = out
            .into_iter()
            .flat_map(|v| {
                DASHES.iter().map(move |d| {
                    let mut w = v.clone();
                    w[p] = Atom::Lit(*d);
                    w
                })
            })
            .collect();
    }
    Ok(out)
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for ch in data.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..4 {
            if i <= ch.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `|base64`, or the three `|base64offset` forms (as pySigma makes them: the
/// value after 0, 1 and 2 leading bytes, with the characters that depend
/// on its neighbours cut off).
fn base64_variants(s: &str, offset: bool) -> Vec<String> {
    if !offset {
        return vec![b64(s.as_bytes())];
    }
    const START: [usize; 3] = [0, 2, 3];
    (0..3)
        .map(|i| {
            let mut data = vec![b' '; i];
            data.extend_from_slice(s.as_bytes());
            let enc = b64(&data);
            let cut = match (s.len() + i) % 3 {
                0 => 0,
                1 => 3,
                _ => 2,
            };
            let end = enc.len().saturating_sub(cut);
            enc.get(START[i]..end).unwrap_or("").to_string()
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Gt,
    Gte,
    Lt,
    Lte,
}

impl Op {
    fn sym(self) -> &'static str {
        match self {
            Op::Gt => ">",
            Op::Gte => ">=",
            Op::Lt => "<",
            Op::Lte => "<=",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Eq,
    Contains,
    Starts,
    Ends,
    Re,
    Cidr,
    Exists,
    Cmp(Op),
}

#[derive(Debug, Clone)]
struct Mods {
    kind: Kind,
    all: bool,
    cased: bool,
    /// Some(false) base64, Some(true) base64offset
    b64: Option<bool>,
    windash: bool,
    re_flags: String,
}

enum ModErr {
    Bad(String),
    Unsupported(String),
}

fn parse_mods(list: &[&str]) -> Result<Mods, ModErr> {
    let mut m = Mods {
        kind: Kind::Eq,
        all: false,
        cased: false,
        b64: None,
        windash: false,
        re_flags: String::new(),
    };
    let mut kind_name = "";
    for &name in list {
        let k = match name {
            "contains" => Some(Kind::Contains),
            "startswith" => Some(Kind::Starts),
            "endswith" => Some(Kind::Ends),
            "re" => Some(Kind::Re),
            "cidr" => Some(Kind::Cidr),
            "exists" => Some(Kind::Exists),
            "gt" => Some(Kind::Cmp(Op::Gt)),
            "gte" => Some(Kind::Cmp(Op::Gte)),
            "lt" => Some(Kind::Cmp(Op::Lt)),
            "lte" => Some(Kind::Cmp(Op::Lte)),
            _ => None,
        };
        if let Some(k) = k {
            if m.kind != Kind::Eq {
                return Err(ModErr::Bad(format!(
                    "modifiers |{} and |{} do not go together",
                    kind_name, name
                )));
            }
            m.kind = k;
            kind_name = name;
            continue;
        }
        match name {
            "all" => m.all = true,
            "cased" => m.cased = true,
            "windash" => m.windash = true,
            "base64" | "base64offset" => {
                if m.b64.is_some() {
                    return Err(ModErr::Bad(
                        "|base64 and |base64offset do not go together".into(),
                    ));
                }
                m.b64 = Some(name == "base64offset");
            }
            "i" | "m" | "s" => {
                if m.kind != Kind::Re {
                    return Err(ModErr::Bad(format!("|{} only follows |re", name)));
                }
                if !m.re_flags.contains(name) {
                    m.re_flags.push_str(name);
                }
            }
            other => return Err(ModErr::Unsupported(other.to_string())),
        }
    }
    let stringy = matches!(
        m.kind,
        Kind::Eq | Kind::Contains | Kind::Starts | Kind::Ends
    );
    if (m.b64.is_some() || m.windash) && !stringy {
        return Err(ModErr::Bad(format!(
            "|{} does not go with |base64, |base64offset or |windash",
            kind_name
        )));
    }
    Ok(m)
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let bad = || format!("bad CIDR {:?} (e.g. 10.0.0.0/8 or 2001:db8::/32)", s);
    let (ip, len) = s.trim().split_once('/').ok_or_else(bad)?;
    let ip: IpAddr = ip.parse().map_err(|_| bad())?;
    let len: u8 = len.parse().map_err(|_| bad())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if len > max {
        return Err(bad());
    }
    Ok((ip, len))
}

fn in_cidr(ip: IpAddr, net: (IpAddr, u8)) -> bool {
    match (ip, net.0) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if net.1 == 0 {
                0
            } else {
                u32::MAX << (32 - net.1)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if net.1 == 0 {
                0
            } else {
                u128::MAX << (128 - net.1)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// One compiled value test.
#[derive(Debug, Clone)]
enum Pat {
    /// The field is absent or null.
    Null,
    Exists(bool),
    Str {
        atoms: Vec<Atom>,
        cased: bool,
        re: Regex,
    },
    Re {
        src: String,
        flags: String,
        re: Regex,
    },
    Cidr {
        src: String,
        net: (IpAddr, u8),
    },
    Cmp {
        op: Op,
        n: f64,
    },
}

/// One `field|modifiers: values` entry. `field` is None for keywords.
#[derive(Debug, Clone)]
struct FieldTest {
    field: Option<String>,
    /// As written in the rule, for messages.
    key: String,
    all: bool,
    /// One entry per value written; each holds the alternatives it expands
    /// to (windash, base64offset), any of which may match.
    values: Vec<Vec<Pat>>,
}

/// A search identifier: any of these groups, each needing all its tests.
type Search = Vec<Vec<FieldTest>>;

fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn compile_value(m: &Mods, keyword: bool, v: &Value) -> Result<Vec<Pat>, String> {
    match m.kind {
        Kind::Exists => match v {
            Value::Bool(b) if !keyword => Ok(vec![Pat::Exists(*b)]),
            _ => Err("|exists takes true or false, after a field name".into()),
        },
        _ if v.is_null() => {
            if m.kind == Kind::Eq && m.b64.is_none() && !m.windash && !keyword {
                Ok(vec![Pat::Null])
            } else {
                Err("null only goes with a field and no modifier".into())
            }
        }
        Kind::Cmp(op) => {
            let n = match v {
                Value::Number(n) => n.as_f64(),
                Value::String(s) => s.trim().parse::<f64>().ok(),
                _ => None,
            }
            .ok_or_else(|| format!("|{} takes a number", op_name(op)))?;
            Ok(vec![Pat::Cmp { op, n }])
        }
        Kind::Cidr => {
            let s = v.as_str().ok_or("|cidr takes a network like 10.0.0.0/8")?;
            Ok(vec![Pat::Cidr {
                src: s.trim().to_string(),
                net: parse_cidr(s)?,
            }])
        }
        Kind::Re => {
            let s = scalar_text(v).ok_or("|re takes a regular expression")?;
            let full = if m.re_flags.is_empty() {
                s.clone()
            } else {
                format!("(?{}){}", m.re_flags, s)
            };
            let re = Regex::new(&full)
                .map_err(|e| format!("|re pattern {:?} does not compile: {}", s, e))?;
            Ok(vec![Pat::Re {
                src: s,
                flags: m.re_flags.clone(),
                re,
            }])
        }
        Kind::Eq | Kind::Contains | Kind::Starts | Kind::Ends => {
            let s = scalar_text(v).ok_or("a value must be a string, number, boolean or null")?;
            let base = atoms_of(&s);
            let mut variants = if m.windash {
                windash(&base)?
            } else {
                vec![base]
            };
            if let Some(offset) = m.b64 {
                if variants.iter().any(|a| a.iter().any(is_wild)) {
                    return Err("|base64 and |base64offset values cannot hold wildcards".into());
                }
                variants = variants
                    .iter()
                    .flat_map(|a| base64_variants(&lit_text(a), offset))
                    .map(|s| literal(&s))
                    .collect();
            }
            // Keywords match anywhere.
            let kind = if keyword && m.kind == Kind::Eq {
                Kind::Contains
            } else {
                m.kind
            };
            variants
                .into_iter()
                .map(|a| {
                    let atoms = match kind {
                        Kind::Contains => {
                            let mut w = vec![Atom::Many];
                            w.extend(a);
                            w.push(Atom::Many);
                            w
                        }
                        Kind::Starts => {
                            let mut w = a;
                            w.push(Atom::Many);
                            w
                        }
                        Kind::Ends => {
                            let mut w = vec![Atom::Many];
                            w.extend(a);
                            w
                        }
                        _ => a,
                    };
                    let re = atoms_regex(&atoms, m.cased)?;
                    Ok(Pat::Str {
                        atoms,
                        cased: m.cased,
                        re,
                    })
                })
                .collect()
        }
    }
}

fn op_name(op: Op) -> &'static str {
    match op {
        Op::Gt => "gt",
        Op::Gte => "gte",
        Op::Lt => "lt",
        Op::Lte => "lte",
    }
}

/// What compiling a rule found besides the rule itself.
#[derive(Default)]
struct Found {
    errors: Vec<String>,
    unsupported: Vec<String>,
    /// `*x*` without `|contains` and the like.
    hints: Vec<String>,
}

fn compile_map(
    ident: &str,
    obj: &serde_json::Map<String, Value>,
    map: &FieldMap,
    f: &mut Found,
) -> Vec<FieldTest> {
    if obj.is_empty() {
        f.errors.push(format!("{}: an empty map", ident));
    }
    let mut out = Vec::new();
    for (key, val) in obj {
        let mut parts = key.split('|');
        let field = parts.next().unwrap_or("").trim().to_string();
        let names: Vec<&str> = parts.collect();
        let mods = match parse_mods(&names) {
            Ok(m) => m,
            Err(ModErr::Unsupported(m)) => {
                f.unsupported.push(format!(
                    "{}: modifier |{} is not supported by indra detect",
                    ident, m
                ));
                continue;
            }
            Err(ModErr::Bad(e)) => {
                f.errors.push(format!("{}: {}: {}", ident, key, e));
                continue;
            }
        };
        let raw: Vec<&Value> = match val {
            Value::Array(a) => a.iter().collect(),
            v => vec![v],
        };
        if raw.is_empty() {
            f.errors
                .push(format!("{}: {}: an empty list of values", ident, key));
            continue;
        }
        let keyword = field.is_empty();
        let mut values = Vec::new();
        let mut ok = true;
        for v in raw {
            if v.is_array() || v.is_object() {
                f.errors.push(format!(
                    "{}: {}: a value must be a string, number, boolean or null",
                    ident, key
                ));
                ok = false;
                continue;
            }
            if mods.kind == Kind::Eq && !keyword {
                if let Some(s) = v.as_str() {
                    if let Some(h) = wildcard_hint(s) {
                        f.hints.push(format!(
                            "{}: {}: {:?} would read better as |{}",
                            ident, key, s, h
                        ));
                    }
                }
            }
            match compile_value(&mods, keyword, v) {
                Ok(p) => values.push(p),
                Err(e) => {
                    f.errors.push(format!("{}: {}: {}", ident, key, e));
                    ok = false;
                }
            }
        }
        if !ok {
            continue;
        }
        out.push(FieldTest {
            field: if keyword {
                None
            } else {
                Some(map.get(&field).cloned().unwrap_or(field))
            },
            key: key.clone(),
            all: mods.all,
            values,
        });
    }
    out
}

/// `*x*` -> contains, `x*` -> startswith, `*x` -> endswith, when the rest
/// holds no wildcard.
fn wildcard_hint(s: &str) -> Option<&'static str> {
    let a = atoms_of(s);
    let n = a.len();
    if n < 2 {
        return None;
    }
    let (first, last) = (a[0] == Atom::Many, a[n - 1] == Atom::Many);
    if first && last && n >= 3 && !a[1..n - 1].iter().any(is_wild) {
        Some("contains")
    } else if last && !first && !a[..n - 1].iter().any(is_wild) {
        Some("startswith")
    } else if first && !last && !a[1..].iter().any(is_wild) {
        Some("endswith")
    } else {
        None
    }
}

fn compile_search(ident: &str, v: &Value, map: &FieldMap, f: &mut Found) -> Search {
    match v {
        Value::Object(o) => vec![compile_map(ident, o, map, f)],
        Value::Array(a) if a.is_empty() => {
            f.errors.push(format!("{}: an empty list", ident));
            vec![]
        }
        Value::Array(a) if a.iter().all(Value::is_object) => a
            .iter()
            .filter_map(|x| x.as_object())
            .map(|o| compile_map(ident, o, map, f))
            .collect(),
        Value::Array(a) if a.iter().all(|x| !x.is_object() && !x.is_array()) => {
            let mut o = serde_json::Map::new();
            o.insert(String::new(), v.clone());
            vec![compile_map(ident, &o, map, f)]
        }
        Value::Array(_) => {
            f.errors.push(format!(
                "{}: a list must hold only maps or only values",
                ident
            ));
            vec![]
        }
        _ => {
            f.errors.push(format!(
                "{}: a search identifier is a map, a list of maps or a list of values",
                ident
            ));
            vec![]
        }
    }
}

// ---- the condition ------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Cond {
    Id(String),
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    /// `1 of` / `any of` (all false), `all of` (all true); pat is a name with
    /// `*` wildcards, or `them`.
    Of {
        all: bool,
        pat: String,
    },
}

#[derive(Debug, PartialEq)]
enum CondErr {
    Syntax(String),
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Open,
    Close,
    Word(String),
}

const KEYWORDS: [&str; 5] = ["and", "or", "not", "of", "them"];

fn tokens(s: &str) -> Result<Vec<Tok>, CondErr> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c == '|' {
            return Err(CondErr::Unsupported(
                "an aggregation in the condition (`| count() ...`) is not supported by indra detect"
                    .into(),
            ));
        }
        if c == '(' || c == ')' || c.is_whitespace() {
            if !cur.is_empty() {
                out.push(Tok::Word(std::mem::take(&mut cur)));
            }
            if c == '(' {
                out.push(Tok::Open);
            } else if c == ')' {
                out.push(Tok::Close);
            }
        } else if c.is_alphanumeric() || "_*-.".contains(c) {
            cur.push(c);
        } else {
            return Err(CondErr::Syntax(format!("unexpected character {:?}", c)));
        }
    }
    if !cur.is_empty() {
        out.push(Tok::Word(cur));
    }
    Ok(out)
}

struct CondParser {
    t: Vec<Tok>,
    i: usize,
}

impl CondParser {
    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.t.get(self.i), Some(Tok::Word(w)) if w.eq_ignore_ascii_case(kw))
    }

    fn or(&mut self) -> Result<Cond, CondErr> {
        let mut l = self.and()?;
        while self.is_kw("or") {
            self.i += 1;
            let r = self.and()?;
            l = Cond::Or(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn and(&mut self) -> Result<Cond, CondErr> {
        let mut l = self.not()?;
        while self.is_kw("and") {
            self.i += 1;
            let r = self.not()?;
            l = Cond::And(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn not(&mut self) -> Result<Cond, CondErr> {
        if self.is_kw("not") {
            self.i += 1;
            return Ok(Cond::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Cond, CondErr> {
        let syn = |m: String| Err(CondErr::Syntax(m));
        match self.t.get(self.i).cloned() {
            None => syn("the condition ends too early".into()),
            Some(Tok::Close) => syn("unexpected )".into()),
            Some(Tok::Open) => {
                self.i += 1;
                let e = self.or()?;
                if self.t.get(self.i) != Some(&Tok::Close) {
                    return syn("missing )".into());
                }
                self.i += 1;
                Ok(e)
            }
            Some(Tok::Word(w)) => {
                let lw = w.to_ascii_lowercase();
                if lw == "1" || lw == "any" || lw == "all" {
                    self.i += 1;
                    if !self.is_kw("of") {
                        return syn(format!("expected `of` after `{}`", w));
                    }
                    self.i += 1;
                    let pat = match self.t.get(self.i) {
                        Some(Tok::Word(p)) if p.eq_ignore_ascii_case("them") => "them".to_string(),
                        Some(Tok::Word(p))
                            if !KEYWORDS.contains(&p.to_ascii_lowercase().as_str()) =>
                        {
                            p.clone()
                        }
                        _ => return syn(format!("`{} of` needs a name pattern or `them`", w)),
                    };
                    self.i += 1;
                    return Ok(Cond::Of {
                        all: lw == "all",
                        pat,
                    });
                }
                if KEYWORDS.contains(&lw.as_str()) {
                    return syn(format!("unexpected `{}`", w));
                }
                if w.contains('*') {
                    return syn(format!(
                        "`{}`: a name with a wildcard needs `1 of` or `all of`",
                        w
                    ));
                }
                self.i += 1;
                Ok(Cond::Id(w))
            }
        }
    }
}

fn parse_cond(s: &str) -> Result<Cond, CondErr> {
    let t = tokens(s)?;
    if t.is_empty() {
        return Err(CondErr::Syntax("an empty condition".into()));
    }
    let mut p = CondParser { t, i: 0 };
    let c = p.or()?;
    if let Some(tok) = p.t.get(p.i) {
        let w = match tok {
            Tok::Word(w) => w.clone(),
            Tok::Open => "(".into(),
            Tok::Close => ")".into(),
        };
        return Err(CondErr::Syntax(format!("unexpected `{}`", w)));
    }
    Ok(c)
}

/// `*` wildcards only.
fn glob_match(pat: &str, s: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == s;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    let Some(mut rest) = s.strip_prefix(first) else {
        return false;
    };
    for p in &parts[1..parts.len() - 1] {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// The identifiers an `of` pattern names (`them`: all but `_`-prefixed).
fn names_of<'a>(pat: &str, names: &'a [String]) -> Vec<&'a String> {
    names
        .iter()
        .filter(|n| {
            if pat == "them" {
                !n.starts_with('_')
            } else {
                glob_match(pat, n)
            }
        })
        .collect()
}

fn eval_cond(c: &Cond, names: &[String], f: &mut dyn FnMut(&str) -> bool) -> bool {
    match c {
        Cond::Id(n) => f(n),
        Cond::Not(x) => !eval_cond(x, names, f),
        Cond::And(a, b) => eval_cond(a, names, f) && eval_cond(b, names, f),
        Cond::Or(a, b) => eval_cond(a, names, f) || eval_cond(b, names, f),
        Cond::Of { all, pat } => {
            let list = names_of(pat, names);
            if list.is_empty() {
                return false;
            }
            if *all {
                list.iter().all(|n| f(n))
            } else {
                list.iter().any(|n| f(n))
            }
        }
    }
}

/// Undefined names (errors) and the names used, for lint.
fn check_cond(c: &Cond, names: &[String], errors: &mut Vec<String>, used: &mut BTreeSet<String>) {
    match c {
        Cond::Id(n) => {
            if names.contains(n) {
                used.insert(n.clone());
            } else {
                errors.push(format!(
                    "the condition names `{}`, which detection does not define",
                    n
                ));
            }
        }
        Cond::Not(x) => check_cond(x, names, errors, used),
        Cond::And(a, b) | Cond::Or(a, b) => {
            check_cond(a, names, errors, used);
            check_cond(b, names, errors, used);
        }
        Cond::Of { all, pat } => {
            let list = names_of(pat, names);
            if list.is_empty() {
                errors.push(format!(
                    "`{} of {}` matches no search identifier",
                    if *all { "all" } else { "1" },
                    pat
                ));
            }
            used.extend(list.into_iter().cloned());
        }
    }
}

// ---- a compiled rule ----------------------------------------------------------------

/// A rule ready to run.
#[derive(Debug, Clone)]
pub struct Rule {
    pub title: String,
    names: Vec<String>,
    searches: BTreeMap<String, Search>,
    conds: Vec<Cond>,
}

/// A rule file, compiled: the rule when it can run, its first document,
/// and what was found on the way.
struct Compiled {
    rule: Option<Rule>,
    doc: Option<Value>,
    found: Found,
    unused: Vec<String>,
    /// Correlation rule or multi-document file: detection is not checked.
    skipped: bool,
}

fn compile(text: &str, map: &FieldMap) -> Compiled {
    fn out(
        rule: Option<Rule>,
        doc: Option<Value>,
        found: Found,
        unused: Vec<String>,
        skipped: bool,
    ) -> Compiled {
        Compiled {
            rule,
            doc,
            found,
            unused,
            skipped,
        }
    }
    let mut found = Found::default();
    let docs = match parse_yaml(text) {
        Ok(d) => d,
        Err(e) => {
            found.errors.push(format!("YAML does not parse: {}", e));
            return out(None, None, found, vec![], true);
        }
    };
    let Some(doc) = docs.first().cloned() else {
        found.errors.push("an empty file".into());
        return out(None, None, found, vec![], true);
    };
    if !doc.is_object() {
        found
            .errors
            .push("not a Sigma rule (the file is not a YAML mapping)".into());
        return out(None, None, found, vec![], true);
    }
    let has_corr = docs.iter().any(|d| d.get("correlation").is_some());
    if has_corr && !docs.iter().any(|d| d.get("action").is_some()) {
        // Correlation rules are checked and run by deck::correlate.
        return out(None, Some(doc), found, vec![], true);
    }
    if docs.len() > 1 || doc.get("action").is_some() {
        let action = docs
            .iter()
            .find_map(|d| d.get("action").and_then(Value::as_str))
            .map(|a| format!(" (action: {})", a))
            .unwrap_or_default();
        found.unsupported.push(format!(
            "multi-document rule files{} are not supported by indra detect",
            action
        ));
        return out(None, Some(doc), found, vec![], true);
    }
    let Some(det) = doc.get("detection").and_then(Value::as_object) else {
        found.errors.push("no detection (a map)".into());
        return out(None, Some(doc), found, vec![], false);
    };
    let mut names = Vec::new();
    let mut searches = BTreeMap::new();
    for (k, v) in det {
        match k.as_str() {
            "condition" => {}
            "timeframe" => found
                .unsupported
                .push("timeframe is not supported by indra detect (use a correlation rule: type event_count with a timespan)".into()),
            _ => {
                names.push(k.clone());
                searches.insert(k.clone(), compile_search(k, v, map, &mut found));
            }
        }
    }
    let texts: Vec<String> = match det.get("condition") {
        None => {
            found.errors.push("detection has no condition".into());
            vec![]
        }
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) if !a.is_empty() && a.iter().all(Value::is_string) => a
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        Some(_) => {
            found
                .errors
                .push("condition must be a string or a list of strings".into());
            vec![]
        }
    };
    let mut conds = Vec::new();
    let mut used = BTreeSet::new();
    for t in &texts {
        match parse_cond(t) {
            Ok(c) => {
                check_cond(&c, &names, &mut found.errors, &mut used);
                conds.push(c);
            }
            Err(CondErr::Syntax(e)) => found
                .errors
                .push(format!("the condition {:?} does not parse: {}", t, e)),
            Err(CondErr::Unsupported(e)) => found.unsupported.push(e),
        }
    }
    let unused: Vec<String> = if conds.len() == texts.len() {
        names
            .iter()
            .filter(|n| !used.contains(*n))
            .cloned()
            .collect()
    } else {
        vec![]
    };
    let rule =
        (found.errors.is_empty() && found.unsupported.is_empty() && !conds.is_empty()).then(|| {
            Rule {
                title: doc
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                names,
                searches,
                conds,
            }
        });
    out(rule, Some(doc), found, unused, false)
}

/// A rule from the text of one document (for correlation: base rules in a
/// multi-document file).
pub(crate) fn load_rule_text(text: &str, map: &FieldMap) -> Result<Rule, String> {
    let c = compile(text, map);
    if let Some(r) = c.rule {
        return Ok(r);
    }
    let mut why: Vec<String> = c.found.errors;
    why.extend(c.found.unsupported);
    if why.is_empty() {
        why.push("the rule has no usable condition".into());
    }
    Err(why.join("; "))
}

/// A rule ready to run, or why it cannot run.
fn load_rule(path: &Path, map: &FieldMap) -> Result<Rule, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read: {}", e))?;
    let c = compile(&text, map);
    if let Some(r) = c.rule {
        return Ok(r);
    }
    let mut why: Vec<String> = c.found.errors;
    why.extend(c.found.unsupported);
    if why.is_empty() {
        why.push("the rule has no usable condition".into());
    }
    Err(why.join("; "))
}

// ---- matching -----------------------------------------------------------------------

/// The values at a field: the exact key first (a flat key with dots), then
/// a dotted path through nested objects (and through arrays on the way).
pub(crate) fn lookup<'a>(v: &'a Value, path: &str, out: &mut Vec<&'a Value>) {
    match v {
        Value::Array(a) => {
            for x in a {
                lookup(x, path, out);
            }
        }
        Value::Object(m) => {
            if let Some(x) = m.get(path) {
                out.push(x);
                return;
            }
            for (i, c) in path.char_indices() {
                if c == '.' {
                    if let Some(x) = m.get(&path[..i]) {
                        lookup(x, &path[i + 1..], out);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Scalars and objects, with arrays opened up.
fn leaves<'a>(v: &'a Value, out: &mut Vec<&'a Value>) {
    match v {
        Value::Array(a) => a.iter().for_each(|x| leaves(x, out)),
        x => out.push(x),
    }
}

fn value_text(v: &Value) -> Option<String> {
    match v {
        Value::Null | Value::Array(_) => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

impl Pat {
    fn matches(&self, cands: &[&Value]) -> bool {
        match self {
            Pat::Null => cands.iter().all(|v| v.is_null()),
            Pat::Exists(want) => cands.iter().any(|v| !v.is_null()) == *want,
            _ => {
                let mut ls = Vec::new();
                for c in cands {
                    leaves(c, &mut ls);
                }
                ls.into_iter().any(|v| self.matches_one(v))
            }
        }
    }

    fn matches_one(&self, v: &Value) -> bool {
        match self {
            Pat::Str { re, .. } | Pat::Re { re, .. } => {
                value_text(v).map(|t| re.is_match(&t)).unwrap_or(false)
            }
            Pat::Cidr { net, .. } => value_text(v)
                .and_then(|t| t.trim().parse::<IpAddr>().ok())
                .map(|ip| in_cidr(ip, *net))
                .unwrap_or(false),
            Pat::Cmp { op, n } => {
                let x = match v {
                    Value::Number(x) => x.as_f64(),
                    Value::String(s) => s.trim().parse::<f64>().ok(),
                    _ => None,
                };
                match x {
                    Some(x) => match op {
                        Op::Gt => x > *n,
                        Op::Gte => x >= *n,
                        Op::Lt => x < *n,
                        Op::Lte => x <= *n,
                    },
                    None => false,
                }
            }
            Pat::Null | Pat::Exists(_) => false,
        }
    }
}

/// What a keyword is matched against: every value in the event, and the
/// event as JSON text.
fn keyword_texts(ev: &Value) -> Vec<Value> {
    fn walk(v: &Value, out: &mut Vec<Value>) {
        match v {
            Value::Object(m) => m.values().for_each(|x| walk(x, out)),
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            Value::Null => {}
            x => out.push(x.clone()),
        }
    }
    let mut out = Vec::new();
    walk(ev, &mut out);
    out.push(Value::String(ev.to_string()));
    out
}

fn eval_test(t: &FieldTest, ev: &Value) -> bool {
    let kw;
    let mut cands: Vec<&Value> = Vec::new();
    match &t.field {
        Some(f) => lookup(ev, f, &mut cands),
        None => {
            kw = keyword_texts(ev);
            cands.extend(kw.iter());
        }
    }
    let one = |alts: &Vec<Pat>| alts.iter().any(|p| p.matches(&cands));
    if t.all {
        t.values.iter().all(one)
    } else {
        t.values.iter().any(one)
    }
}

impl Rule {
    /// Does the event fire the rule?
    pub fn matches(&self, ev: &Value) -> bool {
        let mut cache: HashMap<String, bool> = HashMap::new();
        let searches = &self.searches;
        let mut f = |n: &str| -> bool {
            if let Some(b) = cache.get(n) {
                return *b;
            }
            let b = searches
                .get(n)
                .map(|s| s.iter().any(|group| group.iter().all(|t| eval_test(t, ev))))
                .unwrap_or(false);
            cache.insert(n.to_string(), b);
            b
        };
        self.conds.iter().any(|c| eval_cond(c, &self.names, &mut f))
    }
}

// ---- lint ---------------------------------------------------------------------------

const LEVELS: [&str; 5] = ["informational", "low", "medium", "high", "critical"];
const STATUSES: [&str; 5] = [
    "stable",
    "test",
    "experimental",
    "deprecated",
    "unsupported",
];

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn technique_re() -> Regex {
    Regex::new(r"^attack\.t\d{4}(\.\d{3})?$").unwrap()
}

pub(crate) fn fixture_paths(rule: &Path) -> (PathBuf, PathBuf) {
    let stem = rule.with_extension("").into_os_string();
    let mut m = stem.clone();
    m.push(".match.jsonl");
    let mut n = stem;
    n.push(".nomatch.jsonl");
    (PathBuf::from(m), PathBuf::from(n))
}

#[derive(Debug, Clone, PartialEq)]
struct Problem {
    error: bool,
    message: String,
}

/// Problems in one rule file. `ids` holds the ids seen so far (lower case)
/// and where.
fn lint_text(path: &Path, text: &str, ids: &mut HashMap<String, PathBuf>) -> Vec<Problem> {
    let mut out = Vec::new();
    let err = |out: &mut Vec<Problem>, m: String| {
        out.push(Problem {
            error: true,
            message: m,
        })
    };
    let warn = |out: &mut Vec<Problem>, m: String| {
        out.push(Problem {
            error: false,
            message: m,
        })
    };
    if let Some(v) = correlate::lint_multi(path, text, |t| {
        lint_text(path, t, ids)
            .into_iter()
            .map(|p| (p.error, p.message))
            .collect()
    }) {
        return v
            .into_iter()
            .map(|(error, message)| Problem { error, message })
            .collect();
    }
    let c = compile(text, &FieldMap::new());
    let Some(doc) = c.doc.as_ref() else {
        for e in c.found.errors {
            err(&mut out, e);
        }
        return out;
    };
    let s = |k: &str| doc.get(k).and_then(Value::as_str).map(str::trim);
    match s("title") {
        Some(t) if !t.is_empty() => {
            if t.chars().count() > 100 {
                warn(&mut out, "the title is over 100 characters".into());
            }
        }
        _ => err(&mut out, "no title".into()),
    }
    match doc.get("id") {
        None => err(&mut out, "no id (a UUID)".into()),
        Some(v) => match v.as_str().map(str::trim) {
            Some(id) if is_uuid(id) => {
                let key = id.to_ascii_lowercase();
                if let Some(first) = ids.get(&key) {
                    err(
                        &mut out,
                        format!("duplicate id {} (also in {})", id, first.display()),
                    );
                } else {
                    ids.insert(key, path.to_path_buf());
                }
            }
            _ => err(&mut out, format!("id {} is not a UUID", v)),
        },
    }
    if !c.skipped {
        let ls = doc.get("logsource").and_then(Value::as_object);
        let has = |k: &str| {
            ls.and_then(|m| m.get(k))
                .and_then(Value::as_str)
                .map(|x| !x.trim().is_empty())
                .unwrap_or(false)
        };
        if ls.is_none() {
            err(&mut out, "no logsource".into());
        } else if !(has("category") || has("product") || has("service")) {
            err(
                &mut out,
                "logsource names none of category, product, service".into(),
            );
        }
    }
    match doc.get("level") {
        None => warn(&mut out, "no level".into()),
        Some(v) => {
            if !v.as_str().map(|l| LEVELS.contains(&l)).unwrap_or(false) {
                err(
                    &mut out,
                    format!("level {} is not one of {}", v, LEVELS.join("|")),
                );
            }
        }
    }
    if let Some(v) = doc.get("status") {
        if !v.as_str().map(|l| STATUSES.contains(&l)).unwrap_or(false) {
            err(
                &mut out,
                format!("status {} is not one of {}", v, STATUSES.join("|")),
            );
        }
    }
    if s("description").map(str::is_empty).unwrap_or(true) {
        warn(&mut out, "no description".into());
    } else if s("description")
        .map(|d| d.to_ascii_lowercase().starts_with("todo"))
        .unwrap_or(false)
    {
        warn(
            &mut out,
            "description still holds the TODO placeholder".into(),
        );
    }
    let tags: Vec<&Value> = doc
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let tech = technique_re();
    let tag_re = Regex::new(r"^[a-z0-9_-]+\.[a-z0-9._-]+$").unwrap();
    if !tags
        .iter()
        .any(|t| t.as_str().map(|t| tech.is_match(t)).unwrap_or(false))
    {
        warn(
            &mut out,
            "no ATT&CK technique tag (attack.t1234 or attack.t1234.001)".into(),
        );
    }
    for t in &tags {
        if !t.as_str().map(|t| tag_re.is_match(t)).unwrap_or(false) {
            warn(
                &mut out,
                format!("tag {} is not lower-case namespace.name", t),
            );
        }
    }
    let fps: Vec<String> = match doc.get("falsepositives") {
        Some(Value::Array(a)) => a.iter().filter_map(scalar_text).collect(),
        Some(v) => scalar_text(v).into_iter().collect(),
        None => vec![],
    };
    let real = fps.iter().any(|f| {
        let f = f.trim().to_ascii_lowercase();
        !f.is_empty() && f != "unknown" && f != "none" && !f.starts_with("todo")
    });
    if !real
        && fps
            .iter()
            .any(|f| f.trim().to_ascii_lowercase().starts_with("todo"))
    {
        warn(
            &mut out,
            "falsepositives still holds the TODO placeholder: name what else fires it".into(),
        );
    } else if !real {
        warn(
            &mut out,
            "falsepositives is missing, empty or only unknown/none: name what else fires it".into(),
        );
    }
    if doc.get("date").is_none() {
        warn(&mut out, "no date".into());
    }
    for e in c.found.errors {
        err(&mut out, e);
    }
    for u in c.found.unsupported {
        warn(&mut out, u);
    }
    for n in c.unused {
        warn(
            &mut out,
            format!("search identifier `{}` is never used by the condition", n),
        );
    }
    for h in c.found.hints {
        warn(&mut out, h);
    }
    if !c.skipped {
        if let Some(w) = indicator_only(doc) {
            warn(&mut out, w);
        }
    }
    let (m, n) = fixture_paths(path);
    if !m.is_file() && !n.is_file() {
        warn(
            &mut out,
            format!("no fixtures ({} or {})", file_name(&m), file_name(&n)),
        );
    }
    out
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// The lint problems of some rule files, as `detect lint` finds them:
/// (file, is an error, message), in file order, correlation problems last.
fn lint_problems(files: &[PathBuf]) -> Vec<(PathBuf, Problem)> {
    let mut ids = HashMap::new();
    let mut all = Vec::new();
    for f in files {
        let probs = match std::fs::read_to_string(f) {
            Ok(t) => lint_text(f, &t, &mut ids),
            Err(e) => vec![Problem {
                error: true,
                message: format!("cannot read: {}", e),
            }],
        };
        for p in probs {
            all.push((f.clone(), p));
        }
    }
    for (f, error, message) in correlate::Set::load(files, &FieldMap::new()).lint() {
        all.push((f, Problem { error, message }));
    }
    all
}

/// [`lint_problems`] for the console: (file, is an error, message).
pub(crate) fn lint_files(files: &[PathBuf]) -> Vec<(PathBuf, bool, String)> {
    lint_problems(files)
        .into_iter()
        .map(|(f, p)| (f, p.error, p.message))
        .collect()
}

fn run_lint(paths: &[PathBuf], strict: bool, fmt: Fmt) -> Result<ExitCode, String> {
    let as_json = fmt == Fmt::Json;
    let files = rule_files(paths)?;
    let all = lint_problems(&files);
    let errors = all.iter().filter(|(_, p)| p.error).count();
    let warnings = all.len() - errors;
    if matches!(fmt, Fmt::Github | Fmt::Junit) {
        print_lint_ci(fmt, &files, &all, strict);
        return Ok(if errors > 0 || (strict && warnings > 0) {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        });
    }
    if as_json {
        let problems: Vec<Value> = all
            .iter()
            .map(|(f, p)| json!({ "path": f.display().to_string(), "severity": if p.error { "error" } else { "warning" }, "message": p.message }))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "files": files.len(), "errors": errors, "warnings": warnings, "problems": problems }))
                .unwrap_or_default()
        );
    } else {
        for (f, p) in &all {
            println!(
                "{}: {}: {}",
                f.display(),
                if p.error { "error" } else { "warning" },
                p.message
            );
        }
        println!(
            "{} rule file(s): {} error(s), {} warning(s)",
            files.len(),
            errors,
            warnings
        );
    }
    Ok(if errors > 0 || (strict && warnings > 0) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

// ---- test ---------------------------------------------------------------------------

/// JSON lines: (line number, the object or why not). Blank lines and
/// `#` comments are skipped.
pub(crate) fn jsonl(text: &str) -> Vec<(usize, Result<Value, String>)> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|(i, l)| {
            let v = match serde_json::from_str::<Value>(l) {
                Ok(v) if v.is_object() => Ok(v),
                Ok(_) => Err("not a JSON object".to_string()),
                Err(e) => Err(format!("not JSON ({})", e)),
            };
            (i + 1, v)
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
struct FixtureResult {
    /// pass | fail | no fixtures | error
    status: &'static str,
    matched: usize,
    nomatch: usize,
    failures: Vec<String>,
}

/// Run a rule over its fixture texts (None: that file does not exist).
fn run_fixture(rule: &Rule, m: Option<&str>, n: Option<&str>) -> FixtureResult {
    if m.is_none() && n.is_none() {
        return FixtureResult {
            status: "no fixtures",
            matched: 0,
            nomatch: 0,
            failures: vec![],
        };
    }
    let mut failures = Vec::new();
    let mut counts = [0usize; 2];
    for (i, (text, want, label)) in [(m, true, "match"), (n, false, "nomatch")]
        .into_iter()
        .enumerate()
    {
        let Some(text) = text else {
            continue;
        };
        for (line, v) in jsonl(text) {
            counts[i] += 1;
            match v {
                Ok(ev) => {
                    if rule.matches(&ev) != want {
                        failures.push(format!(
                            "{} line {} {}",
                            label,
                            line,
                            if want { "did not fire" } else { "fired" }
                        ));
                    }
                }
                Err(e) => failures.push(format!("{} line {}: {}", label, line, e)),
            }
        }
    }
    FixtureResult {
        status: if failures.is_empty() { "pass" } else { "fail" },
        matched: counts[0],
        nomatch: counts[1],
        failures,
    }
}

/// The fixture results of some rule files, one row each (one per
/// correlation in a correlation file), as `detect test --json` prints them:
/// `path`, `title`, `status` (pass, fail, no fixtures, error),
/// `match_lines`, `nomatch_lines`, `failures` or `error`.
pub(crate) fn fixture_rows(files: &[PathBuf], map: &FieldMap) -> Vec<Value> {
    let mut rows = Vec::new();
    let corr = correlate::Set::load(files, map);
    for f in files {
        if corr.has_correlation(f) {
            rows.extend(corr.fixture_rows(f));
            continue;
        }
        let row = match load_rule(f, map) {
            Err(e) => {
                json!({ "path": f.display().to_string(), "status": "error", "error": e })
            }
            Ok(rule) => {
                let (mp, np) = fixture_paths(f);
                let read = |p: &Path| std::fs::read_to_string(p).ok();
                let (mt, nt) = (read(&mp), read(&np));
                let r = run_fixture(&rule, mt.as_deref(), nt.as_deref());
                json!({ "path": f.display().to_string(), "title": rule.title, "status": r.status,
                        "match_lines": r.matched, "nomatch_lines": r.nomatch, "failures": r.failures })
            }
        };
        rows.push(row);
    }
    rows
}

fn run_fixtures(
    paths: &[PathBuf],
    map: &FieldMap,
    strict: bool,
    fmt: Fmt,
) -> Result<ExitCode, String> {
    let as_json = fmt == Fmt::Json;
    let files = rule_files(paths)?;
    let rows = fixture_rows(&files, map);
    let failed = rows.iter().any(|r| {
        let st = r["status"].as_str().unwrap_or("");
        st == "fail" || st == "error" || (st == "no fixtures" && strict)
    });
    if matches!(fmt, Fmt::Github | Fmt::Junit) {
        print_fixtures_ci(fmt, &rows, strict);
        return Ok(if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        });
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).unwrap_or_default()
        );
    } else {
        for r in &rows {
            let path = r["path"].as_str().unwrap_or("");
            match r["status"].as_str().unwrap_or("") {
                "pass" => println!(
                    "PASS  {}  ({} match, {} nomatch)",
                    path, r["match_lines"], r["nomatch_lines"]
                ),
                "fail" => {
                    let fl: Vec<&str> = r["failures"]
                        .as_array()
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    println!("FAIL  {}: {}", path, fl.join("; "));
                }
                "no fixtures" => println!("NONE  {}: no fixtures", path),
                _ => println!("ERROR {}: {}", path, r["error"].as_str().unwrap_or("")),
            }
        }
        let n = |s: &str| rows.iter().filter(|r| r["status"] == s).count();
        println!(
            "{} rule(s): {} passed, {} failed, {} without fixtures, {} could not be evaluated",
            rows.len(),
            n("pass"),
            n("fail"),
            n("no fixtures"),
            n("error")
        );
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "..."
    }
}

/// Events from a sample: one JSON array, or JSON lines. Returns them and
/// how many lines were skipped as not JSON objects.
pub(crate) fn read_events(text: &str) -> Result<(Vec<Value>, usize), String> {
    if text.trim_start().starts_with('[') {
        let v: Value =
            serde_json::from_str(text).map_err(|e| format!("not a JSON array: {}", e))?;
        let a = v.as_array().cloned().unwrap_or_default();
        let n = a.len();
        let objs: Vec<Value> = a.into_iter().filter(Value::is_object).collect();
        let skipped = n - objs.len();
        return Ok((objs, skipped));
    }
    let mut out = Vec::new();
    let mut skipped = 0;
    for (_, v) in jsonl(text) {
        match v {
            Ok(v) => out.push(v),
            Err(_) => skipped += 1,
        }
    }
    Ok((out, skipped))
}

/// `detect test --events`: every rule (rows: `path`, `title`, `hits`,
/// `events`, `share_percent`, `first`, or `error`) and every correlation
/// (rows as `correlate::Set::events_rows` makes them) over a sample.
pub(crate) fn events_rows(
    files: &[PathBuf],
    map: &FieldMap,
    events: &[Value],
) -> (Vec<Value>, Vec<Value>) {
    let mut rows = Vec::new();
    let corr = correlate::Set::load(files, map);
    let corr_rows = corr.events_rows(events);
    for f in files {
        if corr.has_correlation(f) {
            continue;
        }
        match load_rule(f, map) {
            Err(e) => {
                rows.push(json!({ "path": f.display().to_string(), "error": e }));
            }
            Ok(rule) => {
                let mut hits = 0usize;
                let mut first: Option<&Value> = None;
                for ev in events {
                    if rule.matches(ev) {
                        hits += 1;
                        first.get_or_insert(ev);
                    }
                }
                let share = if events.is_empty() {
                    0.0
                } else {
                    hits as f64 * 100.0 / events.len() as f64
                };
                rows.push(
                    json!({ "path": f.display().to_string(), "title": rule.title, "hits": hits,
                    "events": events.len(), "share_percent": (share * 100.0).round() / 100.0,
                    "first": first.map(|e| clip(&e.to_string(), 300)) }),
                );
            }
        }
    }
    (rows, corr_rows)
}

fn run_events(paths: &[PathBuf], file: &str, map: &FieldMap, fmt: Fmt) -> Result<ExitCode, String> {
    let as_json = fmt == Fmt::Json;
    let files = rule_files(paths)?;
    let text = if file == "-" {
        use std::io::Read;
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("stdin: {}", e))?;
        s
    } else {
        std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {}", file, e))?
    };
    let (events, skipped) = read_events(&text)?;
    let (rows, corr_rows) = events_rows(&files, map, &events);
    let failed = corr_rows.iter().any(|r| r.get("error").is_some())
        || rows.iter().any(|r| r.get("error").is_some());
    if matches!(fmt, Fmt::Github | Fmt::Junit) {
        print_events_ci(fmt, &rows, &corr_rows, events.len());
        return Ok(if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        });
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({ "events": events.len(), "skipped_lines": skipped, "rules": rows, "correlations": corr_rows })
            )
            .unwrap_or_default()
        );
    } else {
        for r in &rows {
            let path = r["path"].as_str().unwrap_or("");
            if let Some(e) = r["error"].as_str() {
                println!("ERROR {}: {}", path, e);
                continue;
            }
            println!(
                "{:>6} hit(s) {:>6.2}%  {}",
                r["hits"].as_u64().unwrap_or(0),
                r["share_percent"].as_f64().unwrap_or(0.0),
                path
            );
            if let Some(first) = r["first"].as_str() {
                println!("         first: {}", first);
            }
        }
        correlate::print_rows(&corr_rows);
        println!(
            "{} event(s){}, {} rule(s)",
            events.len(),
            if skipped > 0 {
                format!(" ({} line(s) skipped: not JSON objects)", skipped)
            } else {
                String::new()
            },
            rows.len()
        );
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

// ---- convert ------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Target {
    Lucene,
    Splunk,
}

/// Reserved in Lucene's query_string syntax (escaped with a backslash).
const LUCENE_RESERVED: &str = "+-=&|><!(){}[]^\"~*?:\\/";

fn lucene_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if LUCENE_RESERVED.contains(c) || c.is_whitespace() {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn lucene_atoms(a: &[Atom]) -> String {
    if a.is_empty() {
        return "\"\"".into();
    }
    a.iter()
        .map(|x| match x {
            Atom::Lit(c) => lucene_escape(&c.to_string()),
            Atom::Many => "*".into(),
            Atom::One => "?".into(),
        })
        .collect()
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `/` in a regular expression, escaped for Lucene's `/.../` form.
fn regex_slashes(s: &str) -> String {
    let mut out = String::new();
    let mut esc = false;
    for c in s.chars() {
        if c == '/' && !esc {
            out.push('\\');
        }
        esc = c == '\\' && !esc;
        out.push(c);
    }
    out
}

fn num_text(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        n.to_string()
    }
}

fn group(parts: Vec<String>, op: &str) -> String {
    if parts.len() == 1 {
        parts.into_iter().next().unwrap_or_default()
    } else {
        format!("({})", parts.join(&format!(" {} ", op)))
    }
}

struct Conv<'a> {
    target: Target,
    notes: &'a mut BTreeSet<String>,
}

impl Conv<'_> {
    fn pat(&mut self, t: &FieldTest, p: &Pat) -> Result<String, String> {
        let splunk = self.target == Target::Splunk;
        let field = match &t.field {
            Some(f) if splunk => {
                if f.chars().any(|c| c.is_whitespace() || "\"'=()".contains(c)) {
                    return Err(format!(
                        "field {:?} needs quoting that this conversion does not do",
                        f
                    ));
                }
                Some(f.clone())
            }
            Some(f) => Some(lucene_escape(f)),
            None => None,
        };
        let Some(f) = field else {
            return self.keyword(t, p);
        };
        Ok(match p {
            Pat::Null if splunk => format!("NOT {}=*", f),
            Pat::Null => format!("NOT _exists_:{}", f),
            Pat::Exists(true) if splunk => format!("{}=*", f),
            Pat::Exists(false) if splunk => format!("NOT {}=*", f),
            Pat::Exists(true) => format!("_exists_:{}", f),
            Pat::Exists(false) => format!("NOT _exists_:{}", f),
            Pat::Str { atoms, cased, .. } => {
                if splunk {
                    if *cased {
                        self.notes.insert(format!(
                            "{}: |cased dropped: Splunk compares values without case",
                            t.key
                        ));
                    }
                    format!("{}={}", f, self.splunk_value(&t.key, atoms))
                } else {
                    if !cased {
                        self.notes.insert("Lucene compares keyword fields with case, Sigma without: a value in another case can be missed".into());
                    }
                    format!("{}:{}", f, lucene_atoms(atoms))
                }
            }
            Pat::Re { src, flags, .. } => {
                if splunk {
                    return Err(format!(
                        "rule field {} uses |re, which has no Splunk search form: add `| regex {}={}` to the search by hand",
                        t.key,
                        f,
                        quoted(src)
                    ));
                }
                if !flags.is_empty() {
                    return Err(format!(
                        "rule field {} uses |re|{}: Lucene regular expressions take no flags",
                        t.key, flags
                    ));
                }
                self.notes.insert("Lucene regular expressions match the whole value and lack some syntax (\\d, lookaround): check each /.../".into());
                format!("{}:/{}/", f, regex_slashes(src))
            }
            Pat::Cidr { src, .. } => {
                if splunk {
                    format!("{}={}", f, quoted(src))
                } else {
                    format!("{}:{}", f, quoted(src))
                }
            }
            Pat::Cmp { op, n } => {
                if splunk {
                    format!("{}{}{}", f, op.sym(), num_text(*n))
                } else {
                    format!("{}:{}{}", f, op.sym(), num_text(*n))
                }
            }
        })
    }

    fn splunk_value(&mut self, key: &str, atoms: &[Atom]) -> String {
        let mut s = String::from("\"");
        for x in atoms {
            match x {
                Atom::Lit('*') => {
                    self.notes.insert(format!(
                        "{}: Splunk cannot match a literal *, so it became a wildcard",
                        key
                    ));
                    s.push('*');
                }
                Atom::Lit('"') => s.push_str("\\\""),
                Atom::Lit('\\') => s.push_str("\\\\"),
                Atom::Lit(c) => s.push(*c),
                Atom::Many => s.push('*'),
                Atom::One => {
                    self.notes.insert(format!(
                        "{}: Splunk has no single-character wildcard, so ? became *",
                        key
                    ));
                    s.push('*');
                }
            }
        }
        s.push('"');
        s
    }

    fn keyword(&mut self, t: &FieldTest, p: &Pat) -> Result<String, String> {
        match p {
            Pat::Str { atoms, .. } => {
                if self.target == Target::Splunk {
                    return Ok(self.splunk_value(&t.key, atoms));
                }
                let mut inner: &[Atom] = atoms;
                if inner.first() == Some(&Atom::Many) && inner.last() == Some(&Atom::Many) {
                    inner = &inner[1..inner.len().saturating_sub(1).max(1)];
                }
                if inner.iter().any(is_wild) {
                    Ok(lucene_atoms(atoms))
                } else {
                    Ok(quoted(&lit_text(inner)))
                }
            }
            Pat::Re { src, flags, .. } if self.target == Target::Lucene && flags.is_empty() => {
                Ok(format!("/{}/", regex_slashes(src)))
            }
            _ => Err(format!(
                "keyword search {} cannot be converted with this modifier",
                if t.key.is_empty() { "list" } else { &t.key }
            )),
        }
    }

    fn test(&mut self, t: &FieldTest) -> Result<String, String> {
        let mut parts = Vec::new();
        for alts in &t.values {
            let mut a = Vec::new();
            for p in alts {
                a.push(self.pat(t, p)?);
            }
            parts.push(group(a, "OR"));
        }
        Ok(group(parts, if t.all { "AND" } else { "OR" }))
    }

    fn search(&mut self, s: &Search) -> Result<String, String> {
        let mut ors = Vec::new();
        for g in s {
            let mut ands = Vec::new();
            for t in g {
                ands.push(self.test(t)?);
            }
            if ands.is_empty() {
                return Err("an empty search identifier".into());
            }
            ors.push(group(ands, "AND"));
        }
        if ors.is_empty() {
            return Err("an empty search identifier".into());
        }
        Ok(group(ors, "OR"))
    }

    fn cond(&mut self, rule: &Rule, c: &Cond) -> Result<String, String> {
        Ok(match c {
            Cond::Id(n) => self.search(
                rule.searches
                    .get(n)
                    .ok_or_else(|| format!("no search identifier {}", n))?,
            )?,
            Cond::Not(x) => {
                let inner = self.cond(rule, x)?;
                if inner.starts_with('(') || !inner.contains(' ') {
                    format!("NOT {}", inner)
                } else {
                    format!("NOT ({})", inner)
                }
            }
            Cond::And(a, b) => format!("({} AND {})", self.cond(rule, a)?, self.cond(rule, b)?),
            Cond::Or(a, b) => format!("({} OR {})", self.cond(rule, a)?, self.cond(rule, b)?),
            Cond::Of { all, pat } => {
                let mut parts = Vec::new();
                for n in names_of(pat, &rule.names) {
                    parts.push(self.cond(rule, &Cond::Id(n.clone()))?);
                }
                if parts.is_empty() {
                    return Err(format!("`of {}` matches no search identifier", pat));
                }
                group(parts, if *all { "AND" } else { "OR" })
            }
        })
    }
}

/// A rule as a query. Notes say where the query differs from the rule.
pub fn convert(
    rule: &Rule,
    target: Target,
    notes: &mut BTreeSet<String>,
) -> Result<String, String> {
    let mut c = Conv { target, notes };
    let mut parts = Vec::new();
    for cond in &rule.conds {
        parts.push(c.cond(rule, cond)?);
    }
    Ok(group(parts, "OR"))
}

/// `detect convert` of one rule file for the console: the query and the
/// notes on where it differs from the rule, or why there is none.
pub(crate) fn convert_file(
    path: &Path,
    target: Target,
    map: &FieldMap,
) -> Result<(String, Vec<String>), String> {
    let rule = load_rule(path, map)?;
    let mut notes = BTreeSet::new();
    let q = convert(&rule, target, &mut notes)?;
    Ok((q, notes.into_iter().collect()))
}

fn target_name(t: Target) -> &'static str {
    match t {
        Target::Lucene => "Lucene",
        Target::Splunk => "Splunk SPL",
    }
}

fn run_convert(path: &Path, target: Target, map: &FieldMap) -> Result<ExitCode, String> {
    if let Some(r) = correlate::convert(path, target, map) {
        return r;
    }
    let rule = load_rule(path, map).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut notes = BTreeSet::new();
    let q = convert(&rule, target, &mut notes).map_err(|e| format!("{}: {}", path.display(), e))?;
    println!("{}", q);
    eprintln!(
        "indra detect: an untested {} conversion of {}: a defender checks it against real data before use.",
        target_name(target),
        path.display()
    );
    for n in notes {
        eprintln!("  note: {}", n);
    }
    Ok(ExitCode::SUCCESS)
}

// ---- backtest -----------------------------------------------------------------------

struct BacktestOpts {
    paths: Vec<PathBuf>,
    source: String,
    since: String,
    until: Option<String>,
    map: FieldMap,
    limit: usize,
    json: bool,
    config: Option<PathBuf>,
}

/// What one rule matched in the window.
#[derive(Default)]
pub(crate) struct Tally {
    hits: usize,
    capped: bool,
    per_day: BTreeMap<String, usize>,
    hosts: BTreeMap<String, usize>,
    /// (ts ms, host, rule or message)
    newest: Vec<(u64, String, String)>,
}

impl Tally {
    fn add(&mut self, e: &crate::deck::siem::Event) {
        self.hits += 1;
        let day = if e.ts == 0 {
            "no time".to_string()
        } else {
            crate::mem::time::format_unix(e.ts / 1000)[..10].to_string()
        };
        *self.per_day.entry(day).or_default() += 1;
        if !e.host.is_empty() {
            *self.hosts.entry(e.host.clone()).or_default() += 1;
        }
        let what = if e.rule.is_empty() {
            &e.message
        } else {
            &e.rule
        };
        let what = if what.is_empty() { &e.raw } else { what };
        self.newest.push((e.ts, e.host.clone(), clip(what, 120)));
        self.newest.sort_by_key(|x| std::cmp::Reverse(x.0));
        self.newest.truncate(3);
    }

    fn top_hosts(&self) -> Vec<(String, usize)> {
        let mut v: Vec<(String, usize)> = self.hosts.iter().map(|(h, n)| (h.clone(), *n)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(5);
        v
    }

    pub(crate) fn view(&self) -> Value {
        json!({
            "hits": self.hits, "limit_reached": self.capped,
            "per_day": self.per_day,
            "top_hosts": self.top_hosts().iter().map(|(h, n)| json!({ "host": h, "hits": n })).collect::<Vec<_>>(),
            "newest": self.newest.iter().map(|(t, h, w)| json!({
                "time": if *t == 0 { String::new() } else { crate::mem::time::format_unix(t / 1000) },
                "host": h, "what": w })).collect::<Vec<_>>(),
        })
    }
}

/// What a backtest found: on Splunk, the SPL of each rule to run there
/// (indra sends Splunk only quoted terms); elsewhere, each rule's tally.
pub(crate) enum Backtest {
    Splunk {
        /// (rule, its SPL or why there is none)
        rules: Vec<(PathBuf, Result<String, String>)>,
        correlations: bool,
    },
    Done {
        source: String,
        kind: String,
        from: u64,
        to: u64,
        skipped_lines: usize,
        /// (rule, title, what it matched or why it could not run)
        rules: Vec<(PathBuf, String, Result<Tally, String>)>,
        correlations: Vec<Value>,
    },
}

impl Backtest {
    /// Did a rule or a correlation fail to run?
    pub(crate) fn failed(&self) -> bool {
        match self {
            Backtest::Splunk { .. } => true,
            Backtest::Done {
                rules,
                correlations,
                ..
            } => {
                rules.iter().any(|(_, _, r)| r.is_err())
                    || correlations.iter().any(|r| r.get("error").is_some())
            }
        }
    }

    /// The result as `detect backtest --json` prints it (Splunk: the SPL per
    /// rule under `splunk`).
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Backtest::Splunk {
                rules,
                correlations,
            } => json!({
                "kind": "splunk",
                "splunk": rules.iter().map(|(f, r)| match r {
                    Ok(q) => json!({ "path": f.display().to_string(), "query": q }),
                    Err(e) => json!({ "path": f.display().to_string(), "error": e }),
                }).collect::<Vec<_>>(),
                "correlations_not_backtested": correlations,
            }),
            Backtest::Done {
                source,
                kind,
                from,
                to,
                skipped_lines,
                rules,
                correlations,
            } => {
                let rows: Vec<Value> = rules
                    .iter()
                    .map(|(f, title, r)| {
                        let mut v = match r {
                            Ok(t) => t.view(),
                            Err(e) => json!({ "error": e }),
                        };
                        v["path"] = json!(f.display().to_string());
                        v["title"] = json!(title);
                        v
                    })
                    .collect();
                json!({ "source": source, "kind": kind, "from": from, "to": to,
                "skipped_lines": skipped_lines, "rules": rows, "correlations": correlations })
            }
        }
    }
}

fn run_backtest(o: BacktestOpts) -> Result<ExitCode, String> {
    let files = rule_files(&o.paths)?;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let s = crate::deck::config::load(crate::deck::config::LoadOptions {
        config: o.config.clone(),
        targets: Vec::new(),
        bind: None,
        read_only: true,
        cwd,
    })?;
    let now = crate::deck::engage::now();
    // The source is checked before the times, as it always was.
    source_cfg(&s, &o.source)?;
    let from = crate::deck::siem::parse_time(&o.since, now)?;
    let to = match &o.until {
        Some(u) => crate::deck::siem::parse_time(u, now)?,
        None => now,
    };
    if to <= from {
        return Err("--until must be after --since".into());
    }
    let bt = backtest(&files, &s, &o.source, from, to, &o.map, o.limit)?;
    let failed = bt.failed();
    match &bt {
        Backtest::Splunk {
            rules,
            correlations,
        } => {
            eprintln!(
                "indra detect: backtest does not run on Splunk: indra sends only quoted terms to Splunk, by design (no pipes, no commands). Run these SPL searches in Splunk yourself (untested conversions: check them first):"
            );
            for (f, r) in rules {
                match r {
                    Ok(q) => println!("# {}\n{}\n", f.display(), q),
                    Err(e) => println!("# {}: {}\n", f.display(), e),
                }
            }
            if *correlations {
                eprintln!("indra detect: correlation rules are not backtested on Splunk; build the threshold in Splunk.");
            }
            return Ok(ExitCode::FAILURE);
        }
        Backtest::Done { .. } if o.json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&bt.to_json()).unwrap_or_default()
            );
        }
        Backtest::Done {
            source,
            kind,
            from,
            to,
            skipped_lines,
            rules: out,
            correlations: corr_rows,
        } => {
            let skipped_lines = *skipped_lines;
            println!(
                "{} ({}) from {} to {}",
                source,
                kind,
                crate::mem::time::format_unix(*from),
                crate::mem::time::format_unix(*to)
            );
            for (f, title, r) in out.iter() {
                println!("\n{}  {}", f.display(), title);
                match r {
                    Err(e) => println!("  error: {}", e),
                    Ok(t) => {
                        println!(
                            "  hits: {}{}",
                            t.hits,
                            if t.capped {
                                " or more (the limit was reached; the breakdown is of those)"
                            } else {
                                ""
                            }
                        );
                        if t.hits == 0 {
                            continue;
                        }
                        let days: Vec<String> = t
                            .per_day
                            .iter()
                            .map(|(d, n)| format!("{} {}", d, n))
                            .collect();
                        println!("  per day (UTC): {}", days.join(", "));
                        let hosts: Vec<String> = t
                            .top_hosts()
                            .iter()
                            .map(|(h, n)| format!("{} ({})", h, n))
                            .collect();
                        if !hosts.is_empty() {
                            println!("  top hosts: {}", hosts.join(", "));
                        }
                        println!("  newest:");
                        for (ts, h, w) in &t.newest {
                            println!(
                                "    {}  {}  {}",
                                if *ts == 0 {
                                    "(no time)".to_string()
                                } else {
                                    crate::mem::time::format_unix(ts / 1000)
                                },
                                if h.is_empty() { "-" } else { h },
                                w
                            );
                        }
                    }
                }
            }
            correlate::print_rows(corr_rows);
            if skipped_lines > 0 {
                println!("\n{} line(s) skipped: not JSON objects", skipped_lines);
            }
        }
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// A configured data source by name, or the error that lists them.
fn source_cfg(
    s: &crate::deck::config::Settings,
    name: &str,
) -> Result<crate::deck::siem::SiemCfg, String> {
    s.siem
        .iter()
        .find(|c| c.name == name)
        .cloned()
        .ok_or_else(|| {
            format!(
                "no data source named '{}' (configured: {}); see `indra siem list`",
                name,
                s.siem
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
}

/// `detect backtest`: what the rules in `files` would have matched on the
/// data source `source` from `from` to `to` (Unix seconds), read-only. A
/// search source runs one query per rule on a runtime of its own, so call
/// this from a blocking thread.
pub(crate) fn backtest(
    files: &[PathBuf],
    s: &crate::deck::config::Settings,
    source: &str,
    from: u64,
    to: u64,
    map: &FieldMap,
    limit: usize,
) -> Result<Backtest, String> {
    use crate::deck::siem;
    let cfg = source_cfg(s, source)?;
    let mut corr = correlate::Set::load(files, map);
    let mut rules: Vec<(PathBuf, Result<Rule, String>)> = files
        .iter()
        .filter(|f| !corr.has_correlation(f))
        .map(|f| (f.clone(), load_rule(f, map)))
        .collect();
    rules.extend(correlate::inline_rules(files, map));
    if cfg.kind == "splunk" {
        let rules = rules
            .into_iter()
            .map(|(f, r)| {
                let q = r.and_then(|rule| {
                    let mut notes = BTreeSet::new();
                    convert(&rule, Target::Splunk, &mut notes)
                        .map_err(|e| format!("cannot convert: {}", e))
                });
                (f, q)
            })
            .collect();
        return Ok(Backtest::Splunk {
            rules,
            correlations: !corr.is_empty(),
        });
    }
    let mut out: Vec<(PathBuf, String, Result<Tally, String>)> = Vec::new();
    let mut skipped_lines = 0usize;
    if cfg.kind == "files" {
        let mut tallies: Vec<Tally> = rules.iter().map(|_| Tally::default()).collect();
        skipped_lines = siem::each_json_line(&cfg, from, to, |v, e| {
            for (i, (_, r)) in rules.iter().enumerate() {
                if let Ok(rule) = r {
                    if rule.matches(v) {
                        tallies[i].add(e);
                    }
                }
            }
            corr.observe(v, e.ts);
        });
        for ((f, r), t) in rules.drain(..).zip(tallies) {
            match r {
                Ok(rule) => out.push((f, rule.title, Ok(t))),
                Err(e) => out.push((f, String::new(), Err(e))),
            }
        }
    } else {
        let src = siem::source(s, source)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let limit = limit.clamp(1, 2000);
        for (f, r) in rules.drain(..) {
            let rule = match r {
                Ok(r) => r,
                Err(e) => {
                    out.push((f, String::new(), Err(e)));
                    continue;
                }
            };
            let mut notes = BTreeSet::new();
            let q = match convert(&rule, Target::Lucene, &mut notes) {
                Ok(q) => q,
                Err(e) => {
                    out.push((f, rule.title, Err(format!("cannot convert: {}", e))));
                    continue;
                }
            };
            let query = siem::Query {
                text: q,
                from,
                to,
                limit,
                min_level: None,
            };
            match rt.block_on(siem::search(&src, &query)) {
                Ok(events) => {
                    let mut t = Tally::default();
                    for e in &events {
                        t.add(e);
                    }
                    t.capped = events.len() >= limit;
                    out.push((f, rule.title, Ok(t)));
                }
                Err(e) => out.push((f, rule.title, Err(e))),
            }
        }
    }
    let correlations = if cfg.kind == "files" {
        corr.rows()
    } else {
        correlate::not_backtested_rows(&corr, &cfg.kind)
    };
    Ok(Backtest::Done {
        source: cfg.name.clone(),
        kind: cfg.kind.clone(),
        from,
        to,
        skipped_lines,
        rules: out,
        correlations,
    })
}

// ---- coverage -----------------------------------------------------------------------

const TACTICS: [&str; 14] = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
];

const NO_TACTIC: &str = "no tactic tag";

/// What coverage needs from a rule.
#[derive(Debug, Clone, PartialEq)]
struct RuleTags {
    path: String,
    title: String,
    level: String,
    status: String,
    /// T1059.001
    techniques: Vec<String>,
    /// execution, ...
    tactics: Vec<String>,
}

fn rule_tags(path: &str, doc: &Value) -> RuleTags {
    let s = |k: &str| {
        doc.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let tech = technique_re();
    let mut techniques = BTreeSet::new();
    let mut tactics = BTreeSet::new();
    for t in doc
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let t = t.trim().to_ascii_lowercase();
        if tech.is_match(&t) {
            techniques.insert(t["attack.".len()..].to_ascii_uppercase());
        } else if let Some(name) = t.strip_prefix("attack.") {
            let name = name.replace('_', "-");
            if TACTICS.contains(&name.as_str()) {
                tactics.insert(name);
            }
        }
    }
    RuleTags {
        path: path.to_string(),
        title: s("title"),
        level: s("level"),
        status: s("status"),
        techniques: techniques.into_iter().collect(),
        tactics: tactics.into_iter().collect(),
    }
}

fn level_rank(l: &str) -> usize {
    LEVELS
        .iter()
        .position(|x| *x == l)
        .map(|i| i + 1)
        .unwrap_or(0)
}

fn normalize_want(w: &str) -> Result<String, String> {
    let u = w.trim().to_ascii_uppercase();
    let re = Regex::new(r"^T\d{4}(\.\d{3})?$").unwrap();
    if re.is_match(&u) {
        Ok(u)
    } else {
        Err(format!(
            "--want {:?}: a technique id is like T1059 or T1059.001",
            w
        ))
    }
}

/// covered | parent only | missing, for one wanted technique.
fn want_status(want: &str, covered: &BTreeSet<String>) -> &'static str {
    if covered.contains(want)
        || covered
            .iter()
            .any(|c| c.starts_with(want) && c[want.len()..].starts_with('.'))
    {
        "covered"
    } else if want
        .split_once('.')
        .map(|(parent, _)| covered.contains(parent))
        .unwrap_or(false)
    {
        "parent only"
    } else {
        "missing"
    }
}

/// The coverage report (JSON) and the Navigator layer.
fn coverage(rules: &[RuleTags], wants: &[String]) -> (Value, Value) {
    // technique -> rule indexes
    let mut by_tech: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, r) in rules.iter().enumerate() {
        for t in &r.techniques {
            by_tech.entry(t.clone()).or_default().push(i);
        }
    }
    let stats = |idx: &[usize]| {
        let highest = idx
            .iter()
            .map(|&i| rules[i].level.as_str())
            .max_by_key(|l| level_rank(l))
            .unwrap_or("")
            .to_string();
        let exp_only = idx.iter().all(|&i| rules[i].status == "experimental");
        (highest, exp_only)
    };
    // tactic -> technique -> rule indexes
    let mut by_tactic: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (i, r) in rules.iter().enumerate() {
        let tactics: Vec<String> = if r.tactics.is_empty() {
            vec![NO_TACTIC.to_string()]
        } else {
            r.tactics.clone()
        };
        for ta in &tactics {
            for te in &r.techniques {
                by_tactic
                    .entry(ta.clone())
                    .or_default()
                    .entry(te.clone())
                    .or_default()
                    .push(i);
            }
        }
    }
    // Tactics in ATT&CK order, then "no tactic tag".
    let mut order: Vec<String> = TACTICS
        .iter()
        .map(|s| s.to_string())
        .filter(|t| by_tactic.contains_key(t))
        .collect();
    if by_tactic.contains_key(NO_TACTIC) {
        order.push(NO_TACTIC.into());
    }
    let tactics: Vec<Value> = order
        .iter()
        .map(|ta| {
            let techs: Vec<Value> = by_tactic[ta]
                .iter()
                .map(|(te, idx)| {
                    let (highest, exp) = stats(idx);
                    json!({ "technique": te, "rules": idx.len(), "highest_level": highest, "experimental_only": exp })
                })
                .collect();
            json!({ "tactic": ta, "techniques": techs })
        })
        .collect();
    let untagged: Vec<Value> = rules
        .iter()
        .filter(|r| r.techniques.is_empty())
        .map(|r| json!({ "path": r.path, "title": r.title }))
        .collect();
    let mut levels: BTreeMap<String, usize> = BTreeMap::new();
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    for r in rules {
        let l = if r.level.is_empty() { "none" } else { &r.level };
        *levels.entry(l.to_string()).or_default() += 1;
        let s = if r.status.is_empty() {
            "none"
        } else {
            &r.status
        };
        *statuses.entry(s.to_string()).or_default() += 1;
    }
    let covered: BTreeSet<String> = by_tech.keys().cloned().collect();
    let want_rows: Vec<Value> = wants
        .iter()
        .map(|w| json!({ "technique": w, "status": want_status(w, &covered) }))
        .collect();
    let report = json!({
        "rules": rules.len(),
        "techniques": by_tech.len(),
        "tactics": tactics,
        "rules_without_technique": untagged,
        "by_level": levels,
        "by_status": statuses,
        "wanted": want_rows,
    });
    let mut techniques: Vec<Value> = by_tech
        .iter()
        .map(|(te, idx)| {
            let titles: Vec<&str> = idx.iter().map(|&i| rules[i].title.as_str()).collect();
            json!({ "techniqueID": te, "score": idx.len(), "comment": titles.join("; ") })
        })
        .collect();
    for w in wants {
        if want_status(w, &covered) == "missing" {
            techniques.push(json!({ "techniqueID": w, "score": 0, "color": "#e60d0d",
                                    "comment": "wanted, no rule covers it" }));
        }
    }
    let max = by_tech.values().map(Vec::len).max().unwrap_or(1).max(1);
    let layer = json!({
        "name": "indra detect coverage",
        "versions": { "layer": "4.5", "navigator": "4.9.1" },
        "domain": "enterprise-attack",
        "description": format!("Sigma rule coverage from {} rule(s), made by indra detect coverage. Score: the number of rules per technique.", rules.len()),
        "techniques": techniques,
        "gradient": { "colors": ["#ffffff", "#66b1ff", "#0d47a1"], "minValue": 0, "maxValue": max },
    });
    (report, layer)
}

/// Wanted techniques, checked and upper-cased, without repeats, sorted.
pub(crate) fn wanted(want: &[String]) -> Result<Vec<String>, String> {
    Ok(want
        .iter()
        .filter(|w| !w.trim().is_empty())
        .map(|w| normalize_want(w))
        .collect::<Result<BTreeSet<_>, _>>()?
        .into_iter()
        .collect())
}

/// What `detect coverage` makes of some rule files.
pub(crate) struct Coverage {
    /// The report `detect coverage --json` prints (without `detections`).
    pub report: Value,
    /// The ATT&CK Navigator layer.
    pub layer: Value,
    /// Files that are not rules, and why: (file, "not a Sigma rule, skipped" | "skipped: ...").
    pub skipped: Vec<(PathBuf, String)>,
    rules: Vec<RuleTags>,
}

impl Coverage {
    /// Compare with what engagement detection checks (the JSON objects of
    /// `engagements/<id>/detections.json`) saw: the `detections` part of the report.
    pub(crate) fn seen(&self, checks: &[Value]) -> Value {
        let mut seen = Seen::default();
        for c in checks.iter().filter(|c| c.is_object()) {
            add_detections(&mut seen, c);
        }
        detections_report(&seen, &self.rules)
    }
}

/// ATT&CK coverage of some rule files (`wants` from [`wanted`]).
pub(crate) fn coverage_files(files: &[PathBuf], wants: &[String]) -> Coverage {
    let mut rules = Vec::new();
    let mut skipped = Vec::new();
    for f in files {
        let doc = std::fs::read_to_string(f)
            .map_err(|e| e.to_string())
            .and_then(|t| parse_yaml(&t))
            .map(|d| d.into_iter().next());
        match doc {
            Ok(Some(d)) if d.is_object() => rules.push(rule_tags(&f.display().to_string(), &d)),
            Ok(_) => skipped.push((f.clone(), "not a Sigma rule, skipped".to_string())),
            Err(e) => skipped.push((f.clone(), format!("skipped: {}", e))),
        }
    }
    for (p, d) in correlate::extra_docs(files) {
        rules.push(rule_tags(&p, &d));
    }
    let (report, layer) = coverage(&rules, wants);
    Coverage {
        report,
        layer,
        skipped,
        rules,
    }
}

fn run_coverage(
    paths: &[PathBuf],
    want: &[String],
    navigator: Option<&Path>,
    detections: &[PathBuf],
    as_json: bool,
) -> Result<ExitCode, String> {
    let seen = read_detections(detections)?;
    let files = rule_files(paths)?;
    let wants = wanted(want)?;
    let cov = coverage_files(&files, &wants);
    for (f, why) in &cov.skipped {
        eprintln!("{}: {}", f.display(), why);
    }
    let unreadable = cov.skipped.len();
    let (mut report, layer) = (cov.report, cov.layer);
    if let Some(s) = &seen {
        report["detections"] = detections_report(s, &cov.rules);
    }
    if let Some(p) = navigator {
        std::fs::write(
            p,
            serde_json::to_string_pretty(&layer).unwrap_or_default() + "\n",
        )
        .map_err(|e| format!("cannot write {}: {}", p.display(), e))?;
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "{} rule(s), {} technique(s) covered",
            report["rules"], report["techniques"]
        );
        for ta in report["tactics"].as_array().into_iter().flatten() {
            println!("\n{}", ta["tactic"].as_str().unwrap_or(""));
            for te in ta["techniques"].as_array().into_iter().flatten() {
                let line = format!(
                    "  {:<10} {:>3} rule(s)  {:<13} {}",
                    te["technique"].as_str().unwrap_or(""),
                    te["rules"],
                    te["highest_level"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("no level"),
                    if te["experimental_only"] == true {
                        "experimental only"
                    } else {
                        ""
                    }
                );
                println!("{}", line.trim_end());
            }
        }
        let untagged = report["rules_without_technique"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if !untagged.is_empty() {
            println!("\nRules with no technique tag:");
            for r in untagged {
                println!(
                    "  {}  {}",
                    r["path"].as_str().unwrap_or(""),
                    r["title"].as_str().unwrap_or("")
                );
            }
        }
        let counts = |k: &str| {
            report[k]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| format!("{} {}", k, v))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        println!("\nBy level: {}", counts("by_level"));
        println!("By status: {}", counts("by_status"));
        if !wants.is_empty() {
            println!("\nWanted:");
            for w in report["wanted"].as_array().into_iter().flatten() {
                let t = w["technique"].as_str().unwrap_or("");
                let st = w["status"].as_str().unwrap_or("");
                if st == "parent only" {
                    let parent = t.split('.').next().unwrap_or("");
                    println!("  {:<10} parent only (a rule covers {})", t, parent);
                } else {
                    println!("  {:<10} {}", t, st);
                }
            }
        }
        if let Some(p) = navigator {
            println!("\nWrote the ATT&CK Navigator layer to {}", p.display());
        }
        if seen.is_some() {
            print_detections(&report["detections"]);
        }
    }
    Ok(if unreadable > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

// ---- output formats for CI ----------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fmt {
    Text,
    Json,
    Github,
    Junit,
}

fn pick_format(format: Option<&str>, json: bool) -> Fmt {
    match format {
        Some("json") => Fmt::Json,
        Some("github") => Fmt::Github,
        Some("junit") => Fmt::Junit,
        Some(_) => Fmt::Text,
        None if json => Fmt::Json,
        None => Fmt::Text,
    }
}

/// GitHub workflow command data: `%`, CR and LF escaped.
fn gh_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// GitHub workflow command property: the data escapes plus `:` and `,`.
fn gh_prop(s: &str) -> String {
    gh_data(s).replace(':', "%3A").replace(',', "%2C")
}

fn gh_command(level: &str, file: &str, title: &str, message: &str) -> String {
    format!(
        "::{} file={},title={}::{}",
        level,
        gh_prop(file),
        gh_prop(title),
        gh_data(message)
    )
}

fn xml_esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => o.push(c),
        }
    }
    o
}

enum Outcome {
    Pass,
    /// Message and detail.
    Fail(String, String),
    Error(String),
    Skip(String),
}

struct Case {
    name: String,
    outcome: Outcome,
    /// Shown as system-out.
    out: String,
}

struct Suite {
    name: String,
    cases: Vec<Case>,
}

fn junit_xml(name: &str, suites: &[Suite]) -> String {
    let count = |s: &[Suite], f: fn(&Outcome) -> bool| -> usize {
        s.iter()
            .map(|x| x.cases.iter().filter(|c| f(&c.outcome)).count())
            .sum()
    };
    let is_fail: fn(&Outcome) -> bool = |o| matches!(o, Outcome::Fail(..));
    let is_err: fn(&Outcome) -> bool = |o| matches!(o, Outcome::Error(_));
    let is_skip: fn(&Outcome) -> bool = |o| matches!(o, Outcome::Skip(_));
    let mut x = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    x.push_str(&format!(
        "<testsuites name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\">\n",
        xml_esc(name),
        suites.iter().map(|s| s.cases.len()).sum::<usize>(),
        count(suites, is_fail),
        count(suites, is_err),
        count(suites, is_skip)
    ));
    for s in suites {
        let one = std::slice::from_ref(s);
        x.push_str(&format!(
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"{}\">\n",
            xml_esc(&s.name),
            s.cases.len(),
            count(one, is_fail),
            count(one, is_err),
            count(one, is_skip)
        ));
        for c in &s.cases {
            x.push_str(&format!(
                "    <testcase classname=\"{}\" name=\"{}\"",
                xml_esc(&s.name),
                xml_esc(&c.name)
            ));
            let mut inner = String::new();
            match &c.outcome {
                Outcome::Pass => {}
                Outcome::Fail(m, d) => inner.push_str(&format!(
                    "      <failure message=\"{}\">{}</failure>\n",
                    xml_esc(m),
                    xml_esc(d)
                )),
                Outcome::Error(m) => inner.push_str(&format!(
                    "      <error message=\"{}\">{}</error>\n",
                    xml_esc(m),
                    xml_esc(m)
                )),
                Outcome::Skip(m) => {
                    inner.push_str(&format!("      <skipped message=\"{}\"/>\n", xml_esc(m)))
                }
            }
            if !c.out.is_empty() {
                inner.push_str(&format!(
                    "      <system-out>{}</system-out>\n",
                    xml_esc(&c.out)
                ));
            }
            if inner.is_empty() {
                x.push_str("/>\n");
            } else {
                x.push_str(">\n");
                x.push_str(&inner);
                x.push_str("    </testcase>\n");
            }
        }
        x.push_str("  </testsuite>\n");
    }
    x.push_str("</testsuites>\n");
    x
}

fn lint_suites(files: &[PathBuf], all: &[(PathBuf, Problem)], strict: bool) -> Vec<Suite> {
    let text = |v: &[&Problem]| {
        v.iter()
            .map(|p| {
                format!(
                    "{}: {}",
                    if p.error { "error" } else { "warning" },
                    p.message
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    files
        .iter()
        .map(|f| {
            let mine: Vec<&Problem> = all.iter().filter(|(g, _)| g == f).map(|(_, p)| p).collect();
            let failing = mine.iter().find(|p| p.error || strict);
            let (outcome, out) = match failing {
                None => (Outcome::Pass, text(&mine)),
                Some(first) => (
                    Outcome::Fail(first.message.clone(), text(&mine)),
                    String::new(),
                ),
            };
            Suite {
                name: f.display().to_string(),
                cases: vec![Case {
                    name: "lint".into(),
                    outcome,
                    out,
                }],
            }
        })
        .collect()
}

fn print_lint_ci(fmt: Fmt, files: &[PathBuf], all: &[(PathBuf, Problem)], strict: bool) {
    if fmt == Fmt::Github {
        for (f, p) in all {
            println!(
                "{}",
                gh_command(
                    if p.error { "error" } else { "warning" },
                    &f.display().to_string(),
                    "indra detect lint",
                    &p.message
                )
            );
        }
        let errors = all.iter().filter(|(_, p)| p.error).count();
        println!(
            "{} rule file(s): {} error(s), {} warning(s)",
            files.len(),
            errors,
            all.len() - errors
        );
        return;
    }
    print!(
        "{}",
        junit_xml("indra detect lint", &lint_suites(files, all, strict))
    );
}

fn fixture_failures(r: &Value) -> Vec<String> {
    r["failures"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn fixture_group(label: &str, lines: u64, mine: &[&String]) -> Case {
    let name = format!("{} fixtures ({} line(s))", label, lines);
    let (outcome, out) = if let Some(first) = mine.first() {
        let d = mine
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        (Outcome::Fail((*first).clone(), d), String::new())
    } else if lines == 0 {
        (Outcome::Skip("no lines".into()), String::new())
    } else {
        (Outcome::Pass, String::new())
    };
    Case { name, outcome, out }
}

fn fixture_suites(rows: &[Value], strict: bool) -> Vec<Suite> {
    rows.iter()
        .map(|r| {
            let path = r["path"].as_str().unwrap_or("").to_string();
            let cases = match r["status"].as_str().unwrap_or("") {
                "pass" | "fail" => {
                    let fl = fixture_failures(r);
                    let (m, n): (Vec<&String>, Vec<&String>) =
                        fl.iter().partition(|s| s.starts_with("match "));
                    vec![
                        fixture_group("match", r["match_lines"].as_u64().unwrap_or(0), &m),
                        fixture_group("nomatch", r["nomatch_lines"].as_u64().unwrap_or(0), &n),
                    ]
                }
                "no fixtures" => vec![Case {
                    name: "fixtures".into(),
                    outcome: if strict {
                        Outcome::Fail("no fixtures".into(), "no fixtures".into())
                    } else {
                        Outcome::Skip("no fixtures".into())
                    },
                    out: String::new(),
                }],
                _ => vec![Case {
                    name: "load".into(),
                    outcome: Outcome::Error(
                        r["error"]
                            .as_str()
                            .unwrap_or("could not be evaluated")
                            .to_string(),
                    ),
                    out: String::new(),
                }],
            };
            Suite { name: path, cases }
        })
        .collect()
}

fn print_fixtures_ci(fmt: Fmt, rows: &[Value], strict: bool) {
    if fmt == Fmt::Github {
        for r in rows {
            let path = r["path"].as_str().unwrap_or("");
            match r["status"].as_str().unwrap_or("") {
                "fail" => {
                    for f in fixture_failures(r) {
                        println!("{}", gh_command("error", path, "indra detect test", &f));
                    }
                }
                "no fixtures" => println!(
                    "{}",
                    gh_command(
                        if strict { "error" } else { "warning" },
                        path,
                        "indra detect test",
                        "no fixtures"
                    )
                ),
                "pass" => {}
                _ => println!(
                    "{}",
                    gh_command(
                        "error",
                        path,
                        "indra detect test",
                        r["error"].as_str().unwrap_or("could not be evaluated")
                    )
                ),
            }
        }
        let n = |s: &str| rows.iter().filter(|r| r["status"] == s).count();
        println!(
            "{} rule(s): {} passed, {} failed, {} without fixtures, {} could not be evaluated",
            rows.len(),
            n("pass"),
            n("fail"),
            n("no fixtures"),
            rows.len() - n("pass") - n("fail") - n("no fixtures")
        );
        return;
    }
    print!(
        "{}",
        junit_xml("indra detect test", &fixture_suites(rows, strict))
    );
}

/// One line for a correlation rule's result over an event sample: how often
/// it fired and the first group (the same facts as the text output).
fn correlation_summary(r: &Value) -> String {
    let title = r["title"].as_str().unwrap_or("");
    let mut m = format!(
        "{}: {} fired {} time(s) over {} matching event(s)",
        title,
        r["type"].as_str().unwrap_or("correlation"),
        r["firings"],
        r["events_matched"]
    );
    if let Some(f) = r["first"].as_object() {
        let g: Vec<String> = f["group"]
            .as_object()
            .map(|g| {
                g.iter()
                    .map(|(k, v)| format!("{}={}", k, v.as_str().unwrap_or("")))
                    .collect()
            })
            .unwrap_or_default();
        m.push_str(&format!(
            "; first: group [{}] count {} from {} to {}",
            g.join(", "),
            f["count"],
            f["start"].as_str().unwrap_or(""),
            f["end"].as_str().unwrap_or("")
        ));
    }
    m
}

fn print_events_ci(fmt: Fmt, rows: &[Value], corr_rows: &[Value], events: usize) {
    if fmt == Fmt::Github {
        for r in rows {
            let path = r["path"].as_str().unwrap_or("");
            match r["error"].as_str() {
                Some(e) => println!("{}", gh_command("error", path, "indra detect test", e)),
                None => println!(
                    "{}",
                    gh_command(
                        "notice",
                        path,
                        "indra detect test",
                        &format!("{} hit(s) in {} event(s)", r["hits"], events)
                    )
                ),
            }
        }
        for r in corr_rows {
            let path = r["path"].as_str().unwrap_or("");
            if let Some(e) = r["error"].as_str() {
                println!("{}", gh_command("error", path, "indra detect test", e));
            } else if let Some(n) = r["note"].as_str() {
                println!("{}", gh_command("notice", path, "indra detect test", n));
            } else {
                println!(
                    "{}",
                    gh_command("notice", path, "indra detect test", &correlation_summary(r))
                );
            }
        }
        println!(
            "{} event(s), {} rule(s), {} correlation rule(s)",
            events,
            rows.len(),
            corr_rows.len()
        );
        return;
    }
    let mut suites: Vec<Suite> = rows
        .iter()
        .map(|r| {
            let (outcome, out) = match r["error"].as_str() {
                Some(e) => (Outcome::Error(e.to_string()), String::new()),
                None => (
                    Outcome::Pass,
                    format!("{} hit(s) in {} event(s)", r["hits"], events),
                ),
            };
            Suite {
                name: r["path"].as_str().unwrap_or("").to_string(),
                cases: vec![Case {
                    name: "events".into(),
                    outcome,
                    out,
                }],
            }
        })
        .collect();
    for r in corr_rows {
        let (outcome, out) = match (r["error"].as_str(), r["note"].as_str()) {
            (Some(e), _) => (Outcome::Error(e.to_string()), String::new()),
            (None, Some(n)) => (Outcome::Skip(n.to_string()), String::new()),
            (None, None) => (Outcome::Pass, correlation_summary(r)),
        };
        suites.push(Suite {
            name: r["path"].as_str().unwrap_or("").to_string(),
            cases: vec![Case {
                name: "correlation".into(),
                outcome,
                out,
            }],
        });
    }
    print!("{}", junit_xml("indra detect test", &suites));
}

// ---- built-in field maps ------------------------------------------------------------

/// Sigma -> Elastic Common Schema (Windows process, network, file, registry,
/// DNS, authentication and proxy fields, a few Linux auditd ones). Only
/// mappings that are certain: an unmapped field passes through unchanged.
const ECS_FIELDS: &[(&str, &str)] = &[
    ("Image", "process.executable"),
    ("CommandLine", "process.command_line"),
    ("OriginalFileName", "process.pe.original_file_name"),
    ("Description", "process.pe.description"),
    ("Product", "process.pe.product"),
    ("Company", "process.pe.company"),
    ("FileVersion", "process.pe.file_version"),
    ("ProcessId", "process.pid"),
    ("CurrentDirectory", "process.working_directory"),
    ("ParentImage", "process.parent.executable"),
    ("ParentCommandLine", "process.parent.command_line"),
    ("ParentProcessId", "process.parent.pid"),
    ("User", "user.name"),
    ("ImageLoaded", "dll.path"),
    ("SourceIp", "source.ip"),
    ("SourcePort", "source.port"),
    ("DestinationIp", "destination.ip"),
    ("DestinationPort", "destination.port"),
    ("DestinationHostname", "destination.domain"),
    ("Protocol", "network.transport"),
    ("TargetFilename", "file.path"),
    ("TargetObject", "registry.path"),
    ("Details", "registry.data.strings"),
    ("QueryName", "dns.question.name"),
    ("EventID", "event.code"),
    ("Channel", "winlog.channel"),
    ("Provider_Name", "winlog.provider_name"),
    ("Computer", "host.name"),
    ("LogonType", "winlog.logon.type"),
    ("IpAddress", "source.ip"),
    ("c-uri", "url.original"),
    ("c-useragent", "user_agent.original"),
    ("cs-method", "http.request.method"),
    ("sc-status", "http.response.status_code"),
    ("exe", "process.executable"),
    ("comm", "process.name"),
    ("pid", "process.pid"),
];

/// Sigma -> what the Wazuh indexer stores: Sysmon and Windows event data as
/// `data.win.eventdata.<camelCase>`, the event header as `data.win.system.*`,
/// and the Linux audit decoder's `data.audit.*`.
const WAZUH_FIELDS: &[(&str, &str)] = &[
    ("Image", "data.win.eventdata.image"),
    ("CommandLine", "data.win.eventdata.commandLine"),
    ("OriginalFileName", "data.win.eventdata.originalFileName"),
    ("Description", "data.win.eventdata.description"),
    ("Product", "data.win.eventdata.product"),
    ("Company", "data.win.eventdata.company"),
    ("FileVersion", "data.win.eventdata.fileVersion"),
    ("Hashes", "data.win.eventdata.hashes"),
    ("ProcessId", "data.win.eventdata.processId"),
    ("CurrentDirectory", "data.win.eventdata.currentDirectory"),
    ("IntegrityLevel", "data.win.eventdata.integrityLevel"),
    ("User", "data.win.eventdata.user"),
    ("LogonId", "data.win.eventdata.logonId"),
    ("ParentImage", "data.win.eventdata.parentImage"),
    ("ParentCommandLine", "data.win.eventdata.parentCommandLine"),
    ("ParentProcessId", "data.win.eventdata.parentProcessId"),
    ("ParentUser", "data.win.eventdata.parentUser"),
    ("SourceImage", "data.win.eventdata.sourceImage"),
    ("TargetImage", "data.win.eventdata.targetImage"),
    ("GrantedAccess", "data.win.eventdata.grantedAccess"),
    ("CallTrace", "data.win.eventdata.callTrace"),
    ("ImageLoaded", "data.win.eventdata.imageLoaded"),
    ("Signed", "data.win.eventdata.signed"),
    ("Signature", "data.win.eventdata.signature"),
    ("SourceIp", "data.win.eventdata.sourceIp"),
    ("SourcePort", "data.win.eventdata.sourcePort"),
    ("DestinationIp", "data.win.eventdata.destinationIp"),
    ("DestinationPort", "data.win.eventdata.destinationPort"),
    (
        "DestinationHostname",
        "data.win.eventdata.destinationHostname",
    ),
    ("Protocol", "data.win.eventdata.protocol"),
    ("Initiated", "data.win.eventdata.initiated"),
    ("TargetFilename", "data.win.eventdata.targetFilename"),
    ("TargetObject", "data.win.eventdata.targetObject"),
    ("Details", "data.win.eventdata.details"),
    ("PipeName", "data.win.eventdata.pipeName"),
    ("QueryName", "data.win.eventdata.queryName"),
    ("QueryResults", "data.win.eventdata.queryResults"),
    ("NewProcessName", "data.win.eventdata.newProcessName"),
    ("ParentProcessName", "data.win.eventdata.parentProcessName"),
    ("SubjectUserName", "data.win.eventdata.subjectUserName"),
    ("SubjectDomainName", "data.win.eventdata.subjectDomainName"),
    ("TargetUserName", "data.win.eventdata.targetUserName"),
    ("TargetDomainName", "data.win.eventdata.targetDomainName"),
    ("LogonType", "data.win.eventdata.logonType"),
    ("IpAddress", "data.win.eventdata.ipAddress"),
    ("WorkstationName", "data.win.eventdata.workstationName"),
    ("ServiceName", "data.win.eventdata.serviceName"),
    ("EventID", "data.win.system.eventID"),
    ("Channel", "data.win.system.channel"),
    ("Provider_Name", "data.win.system.providerName"),
    ("Computer", "data.win.system.computer"),
    ("exe", "data.audit.exe"),
    ("comm", "data.audit.command"),
    ("pid", "data.audit.pid"),
    ("ppid", "data.audit.ppid"),
    ("uid", "data.audit.uid"),
    ("auid", "data.audit.auid"),
    ("cwd", "data.audit.cwd"),
    ("key", "data.audit.key"),
];

/// Name, one line about it, fields.
type BuiltinMap = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const BUILTIN_MAPS: [BuiltinMap; 2] = [
    (
        "ecs",
        "Elastic Common Schema (Elastic Agent, Beats, Sysmon and Windows integrations)",
        ECS_FIELDS,
    ),
    (
        "wazuh",
        "Wazuh indexer: Sysmon and Windows event data (data.win.*) and Linux audit (data.audit.*)",
        WAZUH_FIELDS,
    ),
];

fn builtin_map(name: &str) -> Option<FieldMap> {
    let n = name.trim().to_ascii_lowercase();
    BUILTIN_MAPS.iter().find(|m| m.0 == n).map(|m| {
        m.2.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    })
}

fn map_toml(m: &BuiltinMap) -> String {
    let mut s = format!(
        "# indra detect built-in field map: {}\n# {}\n# Copy this to a file, extend it and pass the file to --map.\n[fields]\n",
        m.0, m.1
    );
    for (k, v) in m.2 {
        let bare = k
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if bare {
            s.push_str(&format!("{} = \"{}\"\n", k, v));
        } else {
            s.push_str(&format!("\"{}\" = \"{}\"\n", k, v));
        }
    }
    s
}

fn run_maps(name: Option<&str>) -> Result<ExitCode, String> {
    match name {
        None => {
            for m in &BUILTIN_MAPS {
                println!("{:<7} {:>3} field(s)  {}", m.0, m.2.len(), m.1);
            }
            println!("\nUse one with --map NAME; `indra detect maps NAME` prints it as TOML.");
            Ok(ExitCode::SUCCESS)
        }
        Some(n) => {
            let n = n.trim().to_ascii_lowercase();
            match BUILTIN_MAPS.iter().find(|m| m.0 == n) {
                Some(m) => {
                    print!("{}", map_toml(m));
                    Ok(ExitCode::SUCCESS)
                }
                None => Err(format!(
                    "no built-in map named {:?} (built-in: {})",
                    n,
                    BUILTIN_MAPS
                        .iter()
                        .map(|m| m.0)
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
            }
        }
    }
}

// ---- new ----------------------------------------------------------------------------

/// A file name from a title: lower-case ASCII letters and digits, hyphens
/// between words.
fn slugify(title: &str) -> String {
    let mut out = String::new();
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.chars()
        .take(80)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

fn uuid_v4() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("no OS randomness: {}", e))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// `category=process_creation,product=windows` -> key and value pairs.
fn parse_logsource(s: &str) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((k, v)) = part.split_once('=') else {
            return Err(format!(
                "--logsource: {:?} is not key=value (category, product or service)",
                part
            ));
        };
        let (k, v) = (k.trim(), v.trim());
        if !["category", "product", "service"].contains(&k) {
            return Err(format!(
                "--logsource: {:?} is not category, product or service",
                k
            ));
        }
        if v.is_empty()
            || !v
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(format!(
                "--logsource: the value of {} must be letters, digits, _ - or .",
                k
            ));
        }
        if out.iter().any(|(x, _)| x == k) {
            return Err(format!("--logsource: {} is given twice", k));
        }
        out.push((k.to_string(), v.to_string()));
    }
    if out.is_empty() {
        return Err("--logsource names none of category, product, service".into());
    }
    Ok(out)
}

/// The text of a new rule. `date` is YYYY-MM-DD.
fn new_rule_text(
    title: &str,
    id: &str,
    date: &str,
    logsource: &[(String, String)],
    techniques: &[String],
    level: &str,
) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "title: {}\n",
        serde_json::to_string(title).unwrap_or_else(|_| "\"TODO\"".into())
    ));
    s.push_str(&format!("id: {}\n", id));
    s.push_str("status: experimental\n");
    s.push_str("description: TODO describe the behaviour this rule detects and why it matters\n");
    s.push_str(&format!("date: {}\n", date));
    if techniques.is_empty() {
        s.push_str("tags: []\n");
    } else {
        s.push_str("tags:\n");
        for t in techniques {
            s.push_str(&format!("  - attack.{}\n", t.to_ascii_lowercase()));
        }
    }
    s.push_str("logsource:\n");
    for (k, v) in logsource {
        s.push_str(&format!("  {}: {}\n", k, v));
    }
    s.push_str("detection:\n");
    s.push_str("  # One search identifier per idea; combine them in the condition.\n");
    s.push_str("  # Example of a second identifier to keep out a known-good parent:\n");
    s.push_str("  #   filter:\n");
    s.push_str("  #     ParentImage|endswith: '\\trusted.exe'\n");
    s.push_str("  # and then: condition: selection and not filter\n");
    s.push_str("  selection:\n");
    s.push_str("    CommandLine|contains: 'TODO-replace-with-what-the-attacker-does'\n");
    s.push_str("  condition: selection\n");
    s.push_str("falsepositives:\n");
    s.push_str("  - TODO name what else fires this rule\n");
    s.push_str(&format!("level: {}\n", level));
    s
}

/// The file name `detect new` makes from a title (`<slug>.yml`), or why
/// there is none.
pub(crate) fn new_rule_file(title: &str) -> Result<String, String> {
    let title = title.trim();
    if title.is_empty() {
        return Err("--title is empty".into());
    }
    let slug = slugify(title);
    if slug.is_empty() {
        return Err("the title has no letters or digits to make a file name from".into());
    }
    Ok(format!("{}.yml", slug))
}

/// `detect new`: write `<dir>/<slug>.yml` and its two fixture files, never
/// over an existing file (nor through a symlink: the files are created
/// new). Returns the three paths, the rule first.
pub(crate) fn new_rule(
    dir: &Path,
    title: &str,
    logsource: &str,
    techniques: &[String],
    level: &str,
) -> Result<Vec<PathBuf>, String> {
    let title = title.trim();
    let rule = dir.join(new_rule_file(title)?);
    if !LEVELS.contains(&level) {
        return Err(format!(
            "--level {:?} is not one of {}",
            level,
            LEVELS.join("|")
        ));
    }
    let ls = parse_logsource(logsource)?;
    let mut techs = BTreeSet::new();
    for t in techniques.iter().filter(|t| !t.trim().is_empty()) {
        techs.insert(normalize_want(t).map_err(|e| e.replace("--want", "--technique"))?);
    }
    let techs: Vec<String> = techs.into_iter().collect();
    let (mp, np) = fixture_paths(&rule);
    for p in [&rule, &mp, &np] {
        if p.exists() {
            return Err(format!(
                "{} already exists: not overwriting it",
                p.display()
            ));
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
    let date = crate::mem::time::now_iso();
    let text = new_rule_text(title, &uuid_v4()?, &date[..10], &ls, &techs, level);
    let files = [
        (&rule, text),
        (
            &mp,
            "# Events (one JSON object per line) that must fire this rule.\n".to_string(),
        ),
        (
            &np,
            "# Near misses (one JSON object per line) that must not fire this rule.\n".to_string(),
        ),
    ];
    use std::io::Write;
    for (p, body) in &files {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)
            .and_then(|mut f| f.write_all(body.as_bytes()))
            .map_err(|e| format!("cannot write {}: {}", p.display(), e))?;
    }
    Ok(vec![rule.clone(), mp.clone(), np.clone()])
}

/// The levels a rule may have, lowest first.
pub(crate) const RULE_LEVELS: [&str; 5] = LEVELS;

/// The built-in field maps: (name, what it is for, number of fields).
pub(crate) fn builtin_maps() -> Vec<(&'static str, &'static str, usize)> {
    BUILTIN_MAPS.iter().map(|m| (m.0, m.1, m.2.len())).collect()
}

/// A built-in field map by name (`ecs`, `wazuh`); None for another name.
pub(crate) fn builtin_field_map(name: &str) -> Option<FieldMap> {
    builtin_map(name)
}

/// What the console's rule table shows of a rule file: `kind` (rule,
/// correlation or not a rule), `title`, `level`, `status`, `description`,
/// `techniques`, `tactics`, `logsource` (product/category/service). A file
/// with a correlation rule is described by its correlation document.
pub(crate) fn rule_summary(path: &str, text: &str) -> Value {
    let docs = match parse_yaml(text) {
        Ok(d) => d,
        Err(e) => {
            return json!({ "kind": "not a rule", "title": "", "error": format!("YAML does not parse: {}", e),
                "level": "", "status": "", "description": "", "techniques": [], "tactics": [], "logsource": "" })
        }
    };
    let corr = docs.iter().find(|d| d.get("correlation").is_some());
    let doc = corr.or(docs.first()).filter(|d| d.is_object());
    let Some(doc) = doc else {
        return json!({ "kind": "not a rule", "title": "", "level": "", "status": "", "description": "",
            "techniques": [], "tactics": [], "logsource": "" });
    };
    let mut t = rule_tags(path, doc);
    // A correlation file: the techniques and tactics of all its documents.
    if corr.is_some() {
        for d in docs.iter().filter(|d| d.is_object()) {
            let x = rule_tags(path, d);
            t.techniques.extend(x.techniques);
            t.tactics.extend(x.tactics);
        }
        t.techniques.sort();
        t.techniques.dedup();
        t.tactics.sort();
        t.tactics.dedup();
    }
    let ls = doc
        .get("logsource")
        .or_else(|| docs.iter().find_map(|d| d.get("logsource")));
    let logsource: Vec<String> = ["product", "category", "service"]
        .iter()
        .filter_map(|k| {
            ls.and_then(|l| l.get(*k))
                .and_then(Value::as_str)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
        .collect();
    let kind = if corr.is_some() {
        "correlation"
    } else if doc.get("detection").is_some() {
        "rule"
    } else {
        "not a rule"
    };
    json!({
        "kind": kind,
        "title": t.title,
        "level": t.level,
        "status": t.status,
        "description": doc.get("description").and_then(Value::as_str).unwrap_or("").trim(),
        "techniques": t.techniques,
        "tactics": t.tactics,
        "logsource": logsource.join("/"),
        "documents": docs.len(),
    })
}

fn run_new(
    dir: &Path,
    title: &str,
    logsource: &str,
    techniques: &[String],
    level: &str,
) -> Result<ExitCode, String> {
    for p in new_rule(dir, title, logsource, techniques, level)? {
        println!("wrote {}", p.display());
    }
    println!(
        "next: fill in the detection, falsepositives and description, add events to the fixtures, then run `indra detect lint {0}` and `indra detect test {0}`",
        dir.display()
    );
    Ok(ExitCode::SUCCESS)
}

// ---- rules that key only on an indicator ---------------------------------------------

/// What kind of indicator a field test is, when it is a literal IP address,
/// a hash or a user-agent string.
fn indicator_kind(key: &str, val: &Value) -> Option<&'static str> {
    let mut parts = key.split('|');
    let field: String = parts
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.' | ' '))
        .collect::<String>()
        .to_ascii_lowercase();
    let mods: Vec<String> = parts.map(|m| m.trim().to_ascii_lowercase()).collect();
    if field.is_empty()
        || mods.iter().any(|m| {
            matches!(
                m.as_str(),
                "re" | "cidr" | "exists" | "gt" | "gte" | "lt" | "lte" | "fieldref"
            )
        })
    {
        return None;
    }
    let raw: Vec<&Value> = match val {
        Value::Array(a) => a.iter().collect(),
        v => vec![v],
    };
    let texts: Vec<String> = raw
        .iter()
        .map(|v| v.as_str().map(|s| s.trim().to_string()))
        .collect::<Option<Vec<_>>>()?;
    if texts.is_empty() || texts.iter().any(|t| t.is_empty()) {
        return None;
    }
    if field.ends_with("useragent") {
        return Some("a user-agent string");
    }
    let hashy = [
        "md5", "sha1", "sha256", "sha512", "imphash", "hashes", "hash",
    ]
    .iter()
    .any(|h| field.ends_with(h));
    if hashy
        && texts.iter().all(|t| {
            let v = t.rsplit_once('=').map(|(_, v)| v).unwrap_or(t).trim();
            [32, 40, 64, 128].contains(&v.len()) && v.chars().all(|c| c.is_ascii_hexdigit())
        })
    {
        return Some("hashes");
    }
    if texts.iter().all(|t| t.parse::<IpAddr>().is_ok()) {
        return Some("literal IP addresses");
    }
    None
}

/// A lint warning when every search identifier of the rule tests only
/// literal IP addresses, hashes or user-agent strings.
fn indicator_only(doc: &Value) -> Option<String> {
    let det = doc.get("detection")?.as_object()?;
    let mut kinds = BTreeSet::new();
    for (k, v) in det {
        if k == "condition" || k == "timeframe" {
            continue;
        }
        let maps: Vec<&serde_json::Map<String, Value>> = match v {
            Value::Object(o) => vec![o],
            Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_object) => {
                a.iter().filter_map(Value::as_object).collect()
            }
            _ => return None,
        };
        for m in maps {
            if m.is_empty() {
                return None;
            }
            for (key, val) in m {
                kinds.insert(indicator_kind(key, val)?);
            }
        }
    }
    if kinds.is_empty() {
        return None;
    }
    Some(format!(
        "the rule matches only an indicator; add the behaviour or expect it to stop matching (it keys on: {})",
        kinds.into_iter().collect::<Vec<_>>().join(", ")
    ))
}

// ---- coverage: what the SIEM saw in an engagement -------------------------------------

/// What engagement detection checks (`detections.json`) say.
#[derive(Debug, Default, PartialEq)]
struct Seen {
    files: usize,
    steps: u64,
    detected: u64,
    missed: u64,
    techniques: BTreeSet<String>,
}

fn clean_technique(t: &str) -> Option<String> {
    let u = t.trim().to_ascii_uppercase();
    let u = u.strip_prefix("ATTACK.").unwrap_or(&u).to_string();
    Regex::new(r"^T\d{4}(\.\d{3})?$")
        .unwrap()
        .is_match(&u)
        .then_some(u)
}

/// Add one detection check to `seen`.
fn add_detections(seen: &mut Seen, v: &Value) {
    seen.files += 1;
    let mut found: Vec<String> = Vec::new();
    let mut take = |x: &Value| match x {
        Value::String(s) => found.extend(clean_technique(s)),
        Value::Array(a) => {
            for s in a.iter().filter_map(Value::as_str) {
                found.extend(clean_technique(s));
            }
        }
        _ => {}
    };
    take(&v["techniques"]);
    let steps = v["steps"].as_array().cloned().unwrap_or_default();
    for st in &steps {
        for al in st["alerts"].as_array().into_iter().flatten() {
            take(&al["mitre"]);
        }
    }
    seen.techniques.extend(found);
    let n = |k: &str| v["summary"][k].as_u64();
    let det = steps.iter().filter(|s| s["detected"] == true).count() as u64;
    let total = n("steps").unwrap_or(steps.len() as u64);
    let detected = n("detected").unwrap_or(det);
    seen.steps += total;
    seen.detected += detected;
    seen.missed += n("missed").unwrap_or(total.saturating_sub(detected));
}

fn read_detections(files: &[PathBuf]) -> Result<Option<Seen>, String> {
    if files.is_empty() {
        return Ok(None);
    }
    let mut seen = Seen::default();
    for f in files {
        let text = std::fs::read_to_string(f)
            .map_err(|e| format!("--detections {}: cannot read: {}", f.display(), e))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("--detections {}: not JSON: {}", f.display(), e))?;
        if !v.is_object() {
            return Err(format!(
                "--detections {}: not a detection check (expected the JSON object engagements/<id>/detections.json holds)",
                f.display()
            ));
        }
        add_detections(&mut seen, &v);
    }
    Ok(Some(seen))
}

fn detections_report(s: &Seen, rules: &[RuleTags]) -> Value {
    let covered: BTreeSet<String> = rules
        .iter()
        .flat_map(|r| r.techniques.iter().cloned())
        .collect();
    let by = |want: &str| -> Vec<&String> {
        s.techniques
            .iter()
            .filter(|t| want_status(t, &covered) == want)
            .collect()
    };
    json!({
        "files": s.files,
        "steps": s.steps,
        "detected": s.detected,
        "missed": s.missed,
        "techniques_seen": s.techniques,
        "seen_without_rule": by("missing"),
        "seen_parent_only": by("parent only"),
    })
}

fn print_detections(d: &Value) {
    let list = |k: &str| -> Vec<String> {
        d[k].as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    };
    println!(
        "\nSIEM detection check ({} file(s)): {} step(s), {} detected, {} missed",
        d["files"], d["steps"], d["detected"], d["missed"]
    );
    let seen = list("techniques_seen");
    if seen.is_empty() {
        println!("  the alerts named no ATT&CK technique ids: nothing to compare with the rules");
        return;
    }
    println!(
        "  techniques the SIEM named: {} ({})",
        seen.len(),
        seen.join(", ")
    );
    let none = list("seen_without_rule");
    if none.is_empty() {
        println!("  every one has a rule here");
    } else {
        println!("  with no rule in these folders: {}", none.join(", "));
    }
    let parent = list("seen_parent_only");
    if !parent.is_empty() {
        println!(
            "  covered by a rule for the parent technique only: {}",
            parent.join(", ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_from(yaml: &str) -> Rule {
        rule_map(yaml, &FieldMap::new())
    }

    fn rule_map(yaml: &str, map: &FieldMap) -> Rule {
        let c = compile(yaml, map);
        match c.rule {
            Some(r) => r,
            None => panic!(
                "rule did not compile: {:?} {:?}",
                c.found.errors, c.found.unsupported
            ),
        }
    }

    fn det(detection: &str) -> Rule {
        rule_from(&format!(
            "title: t\nlogsource: {{product: windows}}\ndetection:\n{}",
            detection
        ))
    }

    fn fires(r: &Rule, ev: Value) -> bool {
        r.matches(&ev)
    }

    fn compile_errors(detection: &str) -> (Vec<String>, Vec<String>) {
        let c = compile(
            &format!("title: t\ndetection:\n{}", detection),
            &FieldMap::new(),
        );
        (c.found.errors, c.found.unsupported)
    }

    #[test]
    fn plain_values_are_case_insensitive_and_exact() {
        let r = det("  sel:\n    Image: 'C:\\Windows\\System32\\cmd.exe'\n  condition: sel");
        assert!(fires(
            &r,
            json!({"Image": "c:\\windows\\system32\\CMD.EXE"})
        ));
        assert!(!fires(
            &r,
            json!({"Image": "c:\\windows\\system32\\cmd.exe.bak"})
        ));
        assert!(!fires(&r, json!({"Other": "x"})));
    }

    #[test]
    fn wildcards_and_escapes() {
        let r = det("  sel:\n    F: 'a*b?c'\n  condition: sel");
        assert!(fires(&r, json!({"F": "aXXXbYc"})));
        assert!(fires(&r, json!({"F": "abYc"})));
        assert!(!fires(&r, json!({"F": "abc"})));
        let r = det("  sel:\n    F: 'a\\*b\\?c\\\\d'\n  condition: sel");
        assert!(fires(&r, json!({"F": "a*b?c\\d"})));
        assert!(!fires(&r, json!({"F": "aXbYc\\d"})));
        // A backslash before another character is a backslash.
        let r = det("  sel:\n    F: 'C:\\Temp\\x'\n  condition: sel");
        assert!(fires(&r, json!({"F": "C:\\Temp\\x"})));
        assert_eq!(
            atoms_of("a\\*\\?\\\\\\n*?"),
            vec![
                Atom::Lit('a'),
                Atom::Lit('*'),
                Atom::Lit('?'),
                Atom::Lit('\\'),
                Atom::Lit('\\'),
                Atom::Lit('n'),
                Atom::Many,
                Atom::One
            ]
        );
    }

    #[test]
    fn contains_startswith_endswith_all_cased() {
        let r = det("  sel:\n    C|contains: 'mimikatz'\n  condition: sel");
        assert!(fires(&r, json!({"C": "run MimiKatz.exe now"})));
        assert!(!fires(&r, json!({"C": "mimi katz"})));
        let r = det("  sel:\n    C|startswith: 'pow'\n  condition: sel");
        assert!(fires(&r, json!({"C": "PowerShell"})));
        assert!(!fires(&r, json!({"C": "xpow"})));
        let r = det("  sel:\n    C|endswith: '.ps1'\n  condition: sel");
        assert!(fires(&r, json!({"C": "a.PS1"})));
        assert!(!fires(&r, json!({"C": "a.ps1x"})));
        let r =
            det("  sel:\n    C|contains|all:\n      - '-enc'\n      - 'hidden'\n  condition: sel");
        assert!(fires(&r, json!({"C": "powershell -w hidden -enc AAA"})));
        assert!(!fires(&r, json!({"C": "powershell -enc AAA"})));
        let r = det("  sel:\n    C|contains: [a1, b2]\n  condition: sel");
        assert!(fires(&r, json!({"C": "xb2"})));
        let r = det("  sel:\n    C|cased: 'Admin'\n  condition: sel");
        assert!(fires(&r, json!({"C": "Admin"})));
        assert!(!fires(&r, json!({"C": "admin"})));
        let r = det("  sel:\n    C|contains|cased: 'Admin'\n  condition: sel");
        assert!(fires(&r, json!({"C": "xAdminx"})));
        assert!(!fires(&r, json!({"C": "xadminx"})));
    }

    #[test]
    fn regular_expressions() {
        let r = det("  sel:\n    C|re: 'ab+c'\n  condition: sel");
        assert!(fires(&r, json!({"C": "xxabbbcxx"})));
        assert!(!fires(&r, json!({"C": "ABC"})), "case-sensitive by default");
        let r = det("  sel:\n    C|re|i: '^ab+c$'\n  condition: sel");
        assert!(fires(&r, json!({"C": "ABBC"})));
        let r = det("  sel:\n    C|re|m: '^b$'\n  condition: sel");
        assert!(fires(&r, json!({"C": "a\nb\nc"})));
        let r = det("  sel:\n    C|re|s: 'a.b'\n  condition: sel");
        assert!(fires(&r, json!({"C": "a\nb"})));
        let (e, _) = compile_errors("  sel:\n    C|re: 'a(b'\n  condition: sel");
        assert!(e.iter().any(|x| x.contains("does not compile")), "{:?}", e);
        let (e, _) = compile_errors("  sel:\n    C|i: 'a'\n  condition: sel");
        assert!(e.iter().any(|x| x.contains("only follows |re")), "{:?}", e);
    }

    #[test]
    fn cidr_v4_and_v6() {
        let r = det(
            "  sel:\n    ip|cidr:\n      - 10.0.0.0/8\n      - '2001:db8::/32'\n  condition: sel",
        );
        assert!(fires(&r, json!({"ip": "10.20.30.40"})));
        assert!(!fires(&r, json!({"ip": "11.0.0.1"})));
        assert!(fires(&r, json!({"ip": "2001:db8:1::5"})));
        assert!(!fires(&r, json!({"ip": "2001:db9::1"})));
        assert!(!fires(&r, json!({"ip": "not an ip"})));
        let r = det("  sel:\n    ip|cidr: 0.0.0.0/0\n  condition: sel");
        assert!(fires(&r, json!({"ip": "1.2.3.4"})));
        for bad in ["10.0.0.0", "10.0.0.0/33", "x/8", "::/129"] {
            let (e, _) =
                compile_errors(&format!("  sel:\n    ip|cidr: '{}'\n  condition: sel", bad));
            assert!(e.iter().any(|x| x.contains("bad CIDR")), "{}: {:?}", bad, e);
        }
    }

    #[test]
    fn exists_null_and_empty() {
        let r = det("  sel:\n    User|exists: true\n  condition: sel");
        assert!(fires(&r, json!({"User": "a"})));
        assert!(!fires(&r, json!({"User": null})));
        assert!(!fires(&r, json!({"Other": 1})));
        let r = det("  sel:\n    User|exists: false\n  condition: sel");
        assert!(fires(&r, json!({"Other": 1})));
        assert!(!fires(&r, json!({"User": ""})));
        let r = det("  sel:\n    User: null\n  condition: sel");
        assert!(fires(&r, json!({"Other": 1})));
        assert!(fires(&r, json!({"User": null})));
        assert!(!fires(&r, json!({"User": ""})));
        let r = det("  sel:\n    User: ''\n  condition: sel");
        assert!(fires(&r, json!({"User": ""})));
        assert!(!fires(&r, json!({"User": "x"})));
        assert!(!fires(&r, json!({})));
        let (e, _) = compile_errors("  sel:\n    U|exists: 'yes'\n  condition: sel");
        assert!(!e.is_empty());
    }

    #[test]
    fn numbers_compare_as_text_or_numerically() {
        let r = det("  sel:\n    EventID: 4624\n  condition: sel");
        assert!(fires(&r, json!({"EventID": 4624})));
        assert!(fires(&r, json!({"EventID": "4624"})));
        assert!(!fires(&r, json!({"EventID": 46240})));
        let r = det("  sel:\n    Enabled: true\n  condition: sel");
        assert!(fires(&r, json!({"Enabled": true})));
        assert!(fires(&r, json!({"Enabled": "True"})));
        let r = det("  sel:\n    n|gt: 5\n  condition: sel");
        assert!(fires(&r, json!({"n": 6})));
        assert!(fires(&r, json!({"n": "10"})));
        assert!(!fires(&r, json!({"n": 5})));
        assert!(!fires(&r, json!({"n": "abc"})));
        let r = det("  sel:\n    n|gte: 5\n  condition: sel");
        assert!(fires(&r, json!({"n": 5})));
        let r = det("  sel:\n    n|lt: 5\n  condition: sel");
        assert!(fires(&r, json!({"n": 4.5})));
        assert!(!fires(&r, json!({"n": 5})));
        let r = det("  sel:\n    n|lte: 5\n  condition: sel");
        assert!(fires(&r, json!({"n": 5})));
        let (e, _) = compile_errors("  sel:\n    n|gt: abc\n  condition: sel");
        assert!(e.iter().any(|x| x.contains("takes a number")));
    }

    #[test]
    fn base64_and_base64offset() {
        assert_eq!(b64(b"/bin/sh"), "L2Jpbi9zaA==");
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"ab"), "YWI=");
        assert_eq!(
            base64_variants("/bin/sh", true),
            vec!["L2Jpbi9za", "9iaW4vc2", "vYmluL3No"]
        );
        let r = det("  sel:\n    C|base64: '/bin/sh'\n  condition: sel");
        assert!(fires(&r, json!({"C": "L2Jpbi9zaA=="})));
        let r = det("  sel:\n    C|base64offset|contains: '/bin/sh'\n  condition: sel");
        for enc in ["L2Jpbi9zaA==", "IC9iaW4vc2g=", "ICAvYmluL3No"] {
            assert!(
                fires(&r, json!({"C": format!("echo {} | base64 -d", enc)})),
                "{}",
                enc
            );
        }
        assert!(!fires(&r, json!({"C": "nothing"})));
        let (e, _) = compile_errors("  sel:\n    C|base64: 'a*'\n  condition: sel");
        assert!(e.iter().any(|x| x.contains("wildcards")));
    }

    #[test]
    fn windash_expands_dashes_at_word_starts() {
        let r = det("  sel:\n    C|windash|contains: ' -enc '\n  condition: sel");
        assert!(fires(&r, json!({"C": "powershell -enc AAA"})));
        assert!(fires(&r, json!({"C": "powershell /enc AAA"})));
        assert!(fires(&r, json!({"C": "powershell \u{2013}enc AAA"})));
        assert!(fires(&r, json!({"C": "powershell \u{2014}enc AAA"})));
        assert!(fires(&r, json!({"C": "powershell \u{2015}enc AAA"})));
        assert!(!fires(&r, json!({"C": "powershell +enc AAA"})));
        // A dash inside a word is left alone.
        let v = windash(&literal("a-b -c")).unwrap();
        assert_eq!(v.len(), 5);
        assert!(v.iter().all(|x| x[1] == Atom::Lit('-')));
    }

    #[test]
    fn arrays_nested_and_flat_keys() {
        let r = det("  sel:\n    process.name: cmd.exe\n  condition: sel");
        assert!(fires(&r, json!({"process": {"name": "cmd.exe"}})));
        assert!(fires(&r, json!({"process.name": "cmd.exe"})));
        assert!(fires(
            &r,
            json!({"process": [{"name": "x"}, {"name": "cmd.exe"}]})
        ));
        assert!(!fires(&r, json!({"process": {"name": "x"}})));
        // The exact flat key wins over the nested path.
        assert!(!fires(
            &r,
            json!({"process.name": "x", "process": {"name": "cmd.exe"}})
        ));
        let r = det("  sel:\n    tags: b\n  condition: sel");
        assert!(fires(&r, json!({"tags": ["a", "B"]})));
        assert!(!fires(&r, json!({"tags": ["a"]})));
        // Mixed: a flat key inside a nested object.
        let r = det("  sel:\n    a.b.c: 1\n  condition: sel");
        assert!(fires(&r, json!({"a": {"b.c": 1}})));
    }

    #[test]
    fn keywords_match_anywhere() {
        let r = det(
            "  keywords:\n    - 'Failed password'\n    - 'invalid user'\n  condition: keywords",
        );
        assert!(fires(
            &r,
            json!({"message": "sshd: failed PASSWORD for root"})
        ));
        assert!(fires(&r, json!({"a": {"b": ["x", "Invalid user bob"]}})));
        assert!(!fires(&r, json!({"message": "Accepted password"})));
        let r = det("  kw:\n    '|contains|all':\n      - 'foo'\n      - 'bar'\n  condition: kw");
        assert!(fires(&r, json!({"a": "foo", "b": "bar"})));
        assert!(!fires(&r, json!({"a": "foo"})));
        let r = det("  kw:\n    - 'C:\\Windows\\Temp'\n  condition: kw");
        assert!(fires(&r, json!({"p": "c:\\windows\\temp\\x.exe"})));
    }

    #[test]
    fn maps_lists_of_maps_and_field_map() {
        let r = det("  sel:\n    - A: 1\n      B: 2\n    - C: 3\n  condition: sel");
        assert!(fires(&r, json!({"A": 1, "B": 2})));
        assert!(!fires(&r, json!({"A": 1})));
        assert!(fires(&r, json!({"C": 3})));
        let mut map = FieldMap::new();
        map.insert("CommandLine".into(), "process.command_line".into());
        let r = rule_map(
            "title: t\ndetection:\n  sel:\n    CommandLine|contains: whoami\n  condition: sel",
            &map,
        );
        assert!(fires(
            &r,
            json!({"process": {"command_line": "cmd /c whoami"}})
        ));
        assert!(!fires(&r, json!({"CommandLine": "whoami"})));
        assert_eq!(
            parse_map("[fields]\nImage = \"process.executable\"\n").unwrap()["Image"],
            "process.executable"
        );
        assert!(parse_map("Image = 1").is_err());
        assert!(parse_map("[fields]\nImage = 1").is_err());
    }

    #[test]
    fn condition_precedence_and_quantifiers() {
        let names: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let ev = |c: &str, t: &[&str]| {
            let cond = parse_cond(c).unwrap();
            eval_cond(&cond, &names, &mut |n| t.contains(&n))
        };
        // not > and > or
        assert_eq!(
            parse_cond("a or b and not c").unwrap(),
            Cond::Or(
                Box::new(Cond::Id("a".into())),
                Box::new(Cond::And(
                    Box::new(Cond::Id("b".into())),
                    Box::new(Cond::Not(Box::new(Cond::Id("c".into()))))
                ))
            )
        );
        assert!(ev("a or b and not c", &["a", "c"]));
        assert!(!ev("(a or b) and not c", &["a", "c"]));
        assert!(ev("A OR b", &["b"]));
        assert!(ev("a AND NOT b", &["a"]));
        assert!(ev("not not a", &["a"]));
        let names2: Vec<String> = ["sel_a", "sel_b", "filter", "_hidden"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let ev2 = |c: &str, t: &[&str]| {
            eval_cond(&parse_cond(c).unwrap(), &names2, &mut |n| t.contains(&n))
        };
        assert!(ev2("1 of sel_*", &["sel_b"]));
        assert!(ev2("any of sel_*", &["sel_a"]));
        assert!(!ev2("all of sel_*", &["sel_a"]));
        assert!(ev2("all of sel_* and not filter", &["sel_a", "sel_b"]));
        assert!(!ev2(
            "all of sel_* and not filter",
            &["sel_a", "sel_b", "filter"]
        ));
        assert!(
            ev2("all of them", &["sel_a", "sel_b", "filter"]),
            "them skips _hidden"
        );
        assert!(!ev2("1 of them", &["_hidden"]));
        assert!(ev2("1 of _h*", &["_hidden"]));
        assert!(ev2("1 OF them", &["filter"]));
        assert!(glob_match("a*b*c", "aXbYc"));
        assert!(!glob_match("a*b", "ab_"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn condition_errors() {
        for bad in [
            "", "a and", "(a", "a)", "and a", "a b", "1 a", "all of", "sel*", "a = b",
        ] {
            assert!(
                matches!(parse_cond(bad), Err(CondErr::Syntax(_))),
                "{:?} should not parse",
                bad
            );
        }
        assert!(matches!(
            parse_cond("sel | count() > 5"),
            Err(CondErr::Unsupported(_))
        ));
        let (e, _) = compile_errors("  sel:\n    A: 1\n  condition: sel and other");
        assert!(e.iter().any(|x| x.contains("`other`")), "{:?}", e);
        let (e, _) = compile_errors("  sel:\n    A: 1\n  condition: 1 of x*");
        assert!(e.iter().any(|x| x.contains("matches no search identifier")));
        let (_, u) = compile_errors("  sel:\n    A: 1\n  condition: sel | count() > 5");
        assert!(u.iter().any(|x| x.contains("aggregation")));
        let (_, u) = compile_errors("  sel:\n    A: 1\n  timeframe: 5m\n  condition: sel");
        assert!(u.iter().any(|x| x.contains("timeframe")));
        let (_, u) = compile_errors("  sel:\n    A|fieldref: B\n  condition: sel");
        assert!(u.iter().any(|x| x.contains("|fieldref is not supported")));
        let (_, u) = compile_errors("  sel:\n    A|utf16le|base64: B\n  condition: sel");
        assert!(u.iter().any(|x| x.contains("|utf16le")));
        let (e, _) = compile_errors("  sel:\n    A|contains|startswith: B\n  condition: sel");
        assert!(e.iter().any(|x| x.contains("do not go together")));
        // A condition list is an OR.
        let r = det("  a:\n    X: 1\n  b:\n    Y: 2\n  condition:\n    - a\n    - b");
        assert!(fires(&r, json!({"Y": 2})));
    }

    #[test]
    fn unsupported_rules_cannot_be_loaded() {
        let c = compile(
            "title: a\naction: global\n---\ntitle: b\n",
            &FieldMap::new(),
        );
        assert!(c.rule.is_none());
        assert!(c.found.unsupported[0].contains("multi-document"));
        assert!(c.found.unsupported[0].contains("action: global"));
        let c = compile(
            "title: a\ncorrelation:\n  type: event_count\n",
            &FieldMap::new(),
        );
        // Correlation rules are read by deck::correlate, not reported here.
        assert!(c.rule.is_none() && c.skipped && c.found.unsupported.is_empty());
    }

    const GOOD: &str = "title: Suspicious whoami
id: 0b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d
status: experimental
description: whoami run by a web server
date: 2026-11-01
tags:
  - attack.discovery
  - attack.t1033
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    Image|endswith: '\\whoami.exe'
  condition: sel
falsepositives:
  - Admin scripts
level: medium
";

    fn lint_str(text: &str) -> Vec<Problem> {
        lint_text(Path::new("/nonexistent/r.yml"), text, &mut HashMap::new())
    }

    fn has(p: &[Problem], error: bool, s: &str) -> bool {
        p.iter().any(|x| x.error == error && x.message.contains(s))
    }

    #[test]
    fn lint_a_good_rule_has_only_the_fixture_warning() {
        let p = lint_str(GOOD);
        assert_eq!(p.len(), 1, "{:?}", p);
        assert!(has(&p, false, "no fixtures"));
    }

    #[test]
    fn lint_errors() {
        assert!(has(
            &lint_str("title: [unclosed"),
            true,
            "YAML does not parse"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("title: Suspicious whoami\n", "")),
            true,
            "no title"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("0b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d", "123")),
            true,
            "not a UUID"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("id: 0b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d\n", "")),
            true,
            "no id"
        ));
        assert!(has(
            &lint_str(&GOOD.replace(
                "  category: process_creation\n  product: windows\n",
                "  definition: x\n"
            )),
            true,
            "none of category"
        ));
        assert!(has(
            &lint_str(&GOOD.replace(
                "logsource:\n  category: process_creation\n  product: windows\n",
                ""
            )),
            true,
            "no logsource"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("  condition: sel\n", "")),
            true,
            "no condition"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("  condition: sel\n", "  condition: sel and (\n")),
            true,
            "does not parse"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("  condition: sel\n", "  condition: sel or nope\n")),
            true,
            "`nope`"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("Image|endswith: '\\whoami.exe'", "Image|re: '(('")),
            true,
            "does not compile"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("Image|endswith: '\\whoami.exe'", "ip|cidr: 1.2.3.4/40")),
            true,
            "bad CIDR"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("level: medium", "level: severe")),
            true,
            "level"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("status: experimental", "status: beta")),
            true,
            "status"
        ));
        let det_missing = GOOD.replace(
            "detection:\n  sel:\n    Image|endswith: '\\whoami.exe'\n  condition: sel\n",
            "",
        );
        assert!(has(&lint_str(&det_missing), true, "no detection"));
        // Duplicate ids across files.
        let mut ids = HashMap::new();
        assert!(!has(
            &lint_text(Path::new("a.yml"), GOOD, &mut ids),
            true,
            "duplicate"
        ));
        assert!(has(
            &lint_text(Path::new("b.yml"), GOOD, &mut ids),
            true,
            "duplicate id"
        ));
    }

    #[test]
    fn lint_warnings() {
        assert!(has(
            &lint_str(&GOOD.replace("level: medium\n", "")),
            false,
            "no level"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("description: whoami run by a web server\n", "")),
            false,
            "no description"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("  - attack.t1033\n", "")),
            false,
            "no ATT&CK technique tag"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("  - attack.t1033\n", "  - attack.t1033\n  - Attack.T1033\n")),
            false,
            "not lower-case"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("  - Admin scripts\n", "  - Unknown\n")),
            false,
            "falsepositives"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("falsepositives:\n  - Admin scripts\n", "")),
            false,
            "falsepositives"
        ));
        assert!(has(
            &lint_str(&GOOD.replace(
                "  condition: sel\n",
                "  unused:\n    A: 1\n  condition: sel\n"
            )),
            false,
            "`unused` is never used"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("Image|endswith: '\\whoami.exe'", "Image: '*whoami*'")),
            false,
            "|contains"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("Image|endswith: '\\whoami.exe'", "Image: '*\\\\whoami.exe'")),
            false,
            "|endswith"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("Image|endswith: '\\whoami.exe'", "Image: 'C:\\\\*'")),
            false,
            "|startswith"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("Image|endswith", "Image|expand")),
            false,
            "not supported by indra detect"
        ));
        assert!(has(
            &lint_str(&GOOD.replace("date: 2026-11-01\n", "")),
            false,
            "no date"
        ));
        let long = format!("title: {}\n", "x".repeat(101));
        assert!(has(
            &lint_str(&GOOD.replace("title: Suspicious whoami\n", &long)),
            false,
            "over 100"
        ));
        // A correlation rule is checked by deck::correlate (lint_set), not by lint_text.
        let p = lint_str("title: c\nid: 0b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d\ncorrelation:\n  type: event_count\n");
        assert!(!has(&p, false, "not supported"));
        assert!(!p.iter().any(|x| x.error), "{:?}", p);
    }

    #[test]
    fn lint_sees_fixtures_next_to_the_rule() {
        let dir = std::env::temp_dir().join(format!("indra-sigma-lint-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rule = dir.join("whoami.yml");
        std::fs::write(&rule, GOOD).unwrap();
        std::fs::write(dir.join("whoami.match.jsonl"), "{}\n").unwrap();
        let p = lint_text(&rule, GOOD, &mut HashMap::new());
        assert!(p.is_empty(), "{:?}", p);
        let files = rule_files(std::slice::from_ref(&dir)).unwrap();
        assert_eq!(files, vec![rule.clone()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fixtures_pass_and_fail() {
        let r = rule_from(GOOD);
        let m = "# events that must fire\n{\"Image\": \"C:\\\\Windows\\\\System32\\\\whoami.exe\"}\n\n{\"Image\": \"c:\\\\x\\\\WHOAMI.EXE\"}\n";
        let n = "{\"Image\": \"C:\\\\Windows\\\\System32\\\\cmd.exe\"}\n";
        let ok = run_fixture(&r, Some(m), Some(n));
        assert_eq!(ok.status, "pass", "{:?}", ok.failures);
        assert_eq!((ok.matched, ok.nomatch), (2, 1));
        let bad_m = "{\"Image\": \"cmd.exe\"}\n";
        let bad_n = "{\"Image\": \"D:\\\\tools\\\\whoami.exe\"}\nnot json\n[1]\n";
        let f = run_fixture(&r, Some(bad_m), Some(bad_n));
        assert_eq!(f.status, "fail");
        assert_eq!(f.failures.len(), 4, "{:?}", f.failures);
        assert_eq!(f.failures[0], "match line 1 did not fire");
        assert_eq!(f.failures[1], "nomatch line 1 fired");
        assert!(f.failures[2].starts_with("nomatch line 2: not JSON"));
        assert_eq!(f.failures[3], "nomatch line 3: not a JSON object");
        assert_eq!(run_fixture(&r, None, None).status, "no fixtures");
        assert_eq!(run_fixture(&r, None, Some(n)).status, "pass");
    }

    #[test]
    fn events_are_read_as_lines_or_an_array() {
        let (e, s) = read_events("{\"a\":1}\nnope\n\n{\"b\":2}\n").unwrap();
        assert_eq!((e.len(), s), (2, 1));
        let (e, s) = read_events(" [{\"a\":1}, 2, {\"b\":2}]").unwrap();
        assert_eq!((e.len(), s), (2, 1));
        assert!(read_events("[{").is_err());
    }

    fn conv(yaml_det: &str, t: Target) -> Result<String, String> {
        let r = det(yaml_det);
        convert(&r, t, &mut BTreeSet::new())
    }

    #[test]
    fn lucene_conversion() {
        let l = |d: &str| conv(d, Target::Lucene).unwrap();
        assert_eq!(
            l("  sel:\n    Image|endswith: '\\cmd.exe'\n    CommandLine|contains: ' /c '\n  condition: sel"),
            "(CommandLine:*\\ \\/c\\ * AND Image:*\\\\cmd.exe)"
        );
        assert_eq!(
            l("  sel:\n    A: 'x:y(1)'\n  condition: sel"),
            "A:x\\:y\\(1\\)"
        );
        assert_eq!(l("  sel:\n    A: 'a*b?'\n  condition: sel"), "A:a*b?");
        assert_eq!(l("  sel:\n    A: [1, 2]\n  condition: sel"), "(A:1 OR A:2)");
        assert_eq!(
            l("  sel:\n    A|contains|all: [x, y]\n  condition: sel"),
            "(A:*x* AND A:*y*)"
        );
        assert_eq!(l("  sel:\n    A: null\n  condition: sel"), "NOT _exists_:A");
        assert_eq!(
            l("  sel:\n    A|exists: true\n  condition: sel"),
            "_exists_:A"
        );
        assert_eq!(
            l("  sel:\n    A|re: 'a/b.*'\n  condition: sel"),
            "A:/a\\/b.*/"
        );
        assert_eq!(
            l("  sel:\n    ip|cidr: 10.0.0.0/8\n  condition: sel"),
            "ip:\"10.0.0.0/8\""
        );
        assert_eq!(l("  sel:\n    n|gt: 5\n  condition: sel"), "n:>5");
        assert_eq!(l("  sel:\n    n|lte: 2.5\n  condition: sel"), "n:<=2.5");
        assert_eq!(l("  sel:\n    A: ''\n  condition: sel"), "A:\"\"");
        assert_eq!(
            l("  kw:\n    - 'Failed password'\n    - 'a*b'\n  condition: kw"),
            "(\"Failed password\" OR *a*b*)"
        );
        assert_eq!(
            l("  a:\n    X: 1\n  b:\n    Y: 2\n  f:\n    Z: 3\n  condition: (a or b) and not f"),
            "((X:1 OR Y:2) AND NOT Z:3)"
        );
        assert_eq!(
            l("  sel_a:\n    X: 1\n  sel_b:\n    Y: 2\n  condition: all of sel_*"),
            "(X:1 AND Y:2)"
        );
        assert_eq!(
            l("  sel:\n    - X: 1\n      Y: 2\n    - Z: 3\n  condition: not sel"),
            "NOT ((X:1 AND Y:2) OR Z:3)"
        );
        assert_eq!(
            l("  sel:\n    C|windash: '-x'\n  condition: sel"),
            "(C:\\-x OR C:\\/x OR C:\u{2013}x OR C:\u{2014}x OR C:\u{2015}x)"
        );
        assert_eq!(
            l("  sel:\n    C|base64offset|contains: 'ab'\n  condition: sel"),
            "(C:*YW* OR C:*Fi* OR C:*hY*)"
        );
        assert!(conv("  sel:\n    A|re|i: 'x'\n  condition: sel", Target::Lucene).is_err());
    }

    #[test]
    fn splunk_conversion() {
        let s = |d: &str| conv(d, Target::Splunk).unwrap();
        assert_eq!(
            s("  sel:\n    Image|endswith: '\\cmd.exe'\n    CommandLine|contains: 'say \"hi\"'\n  condition: sel"),
            "(CommandLine=\"*say \\\"hi\\\"*\" AND Image=\"*\\\\cmd.exe\")"
        );
        assert_eq!(s("  sel:\n    A|exists: true\n  condition: sel"), "A=*");
        assert_eq!(s("  sel:\n    A: null\n  condition: sel"), "NOT A=*");
        assert_eq!(s("  sel:\n    n|gte: 10\n  condition: sel"), "n>=10");
        assert_eq!(
            s("  sel:\n    ip|cidr: 10.0.0.0/8\n  condition: sel"),
            "ip=\"10.0.0.0/8\""
        );
        assert_eq!(
            s("  a:\n    X: 1\n  f:\n    Z: [3, 4]\n  condition: a and not f"),
            "(X=\"1\" AND NOT (Z=\"3\" OR Z=\"4\"))"
        );
        assert_eq!(s("  kw:\n    - 'evil'\n  condition: kw"), "\"*evil*\"");
        let e = conv(
            "  sel:\n    Cmd|re: 'a.b'\n  condition: sel",
            Target::Splunk,
        )
        .unwrap_err();
        assert!(e.contains("Cmd|re") && e.contains("| regex"), "{}", e);
        let mut notes = BTreeSet::new();
        let r = det("  sel:\n    A: 'a?b'\n  condition: sel");
        assert_eq!(
            convert(&r, Target::Splunk, &mut notes).unwrap(),
            "A=\"a*b\""
        );
        assert!(notes.iter().any(|n| n.contains("single-character")));
    }

    fn tags(path: &str, level: &str, status: &str, t: &[&str]) -> RuleTags {
        let doc = json!({ "title": format!("rule {}", path), "level": level, "status": status, "tags": t });
        rule_tags(path, &doc)
    }

    #[test]
    fn coverage_and_wants() {
        let rules = vec![
            tags(
                "a",
                "high",
                "stable",
                &["attack.execution", "attack.t1059.001"],
            ),
            tags(
                "b",
                "low",
                "experimental",
                &["attack.execution", "attack.t1059.001", "attack.T1110"],
            ),
            tags(
                "c",
                "medium",
                "experimental",
                &["attack.credential_access", "attack.t1110"],
            ),
            tags("d", "critical", "test", &["attack.t1003"]),
            tags("e", "low", "stable", &["detection.threat-hunting"]),
        ];
        assert_eq!(rules[2].tactics, vec!["credential-access"]);
        let wants: Vec<String> = ["T1059", "T1110.001", "T1059.001", "T1021", "T1003.001"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (r, layer) = coverage(&rules, &wants);
        assert_eq!(r["rules"], 5);
        assert_eq!(r["techniques"], 3);
        let tactics: Vec<&str> = r["tactics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["tactic"].as_str().unwrap())
            .collect();
        assert_eq!(tactics, vec!["execution", "credential-access", NO_TACTIC]);
        let exec = &r["tactics"][0]["techniques"];
        // b's T1110 sits under execution too (its only tactic tag).
        assert_eq!(exec[0]["technique"], "T1059.001");
        assert_eq!(exec[0]["rules"], 2);
        assert_eq!(exec[0]["highest_level"], "high");
        assert_eq!(exec[0]["experimental_only"], false);
        assert_eq!(exec[1]["technique"], "T1110");
        assert_eq!(exec[1]["experimental_only"], true);
        assert_eq!(r["tactics"][2]["techniques"][0]["technique"], "T1003");
        assert_eq!(r["rules_without_technique"][0]["path"], "e");
        assert_eq!(r["by_level"]["low"], 2);
        assert_eq!(r["by_status"]["experimental"], 2);
        let st: Vec<(&str, &str)> = r["wanted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| {
                (
                    w["technique"].as_str().unwrap(),
                    w["status"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            st,
            vec![
                ("T1059", "covered"),
                ("T1110.001", "parent only"),
                ("T1059.001", "covered"),
                ("T1021", "missing"),
                ("T1003.001", "parent only"),
            ]
        );
        // T10590 is not a sub-technique of T1059.
        let set: BTreeSet<String> = ["T10590".to_string()].into_iter().collect();
        assert_eq!(want_status("T1059", &set), "missing");
        assert!(normalize_want("t1059.001").is_ok());
        assert!(normalize_want("T159").is_err());
        // The Navigator layer.
        assert_eq!(layer["versions"]["layer"], "4.5");
        assert_eq!(layer["versions"]["navigator"], "4.9.1");
        assert_eq!(layer["domain"], "enterprise-attack");
        assert!(layer["name"].is_string() && layer["description"].is_string());
        assert_eq!(layer["gradient"]["maxValue"], 2);
        let techs = layer["techniques"].as_array().unwrap();
        let t = techs
            .iter()
            .find(|t| t["techniqueID"] == "T1059.001")
            .unwrap();
        assert_eq!(t["score"], 2);
        assert_eq!(t["comment"], "rule a; rule b");
        let missing = techs.iter().find(|t| t["techniqueID"] == "T1021").unwrap();
        assert_eq!(missing["score"], 0);
        assert!(missing["color"].is_string());
        assert!(techs.iter().all(|t| t["techniqueID"] != "T1110.001"));
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "indra-sigma-a-{}-{}-{}",
            name,
            std::process::id(),
            uuid_v4().unwrap()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn slugs_and_uuids() {
        assert_eq!(
            slugify("Suspicious PowerShell -enc  Use!"),
            "suspicious-powershell-enc-use"
        );
        assert_eq!(slugify("  --  "), "");
        assert_eq!(slugify("A"), "a");
        let u = uuid_v4().unwrap();
        assert!(is_uuid(&u));
        assert_eq!(&u[14..15], "4");
        assert!(["8", "9", "a", "b"].contains(&&u[19..20]));
        assert_ne!(u, uuid_v4().unwrap());
    }

    #[test]
    fn logsource_parsing() {
        let ls = parse_logsource("category=process_creation, product=windows").unwrap();
        assert_eq!(ls.len(), 2);
        assert!(parse_logsource("bogus=x").is_err());
        assert!(parse_logsource("category").is_err());
        assert!(parse_logsource("category=a,category=b").is_err());
        assert!(parse_logsource("category=a b").is_err());
        assert!(parse_logsource("").is_err());
    }

    #[test]
    fn new_writes_a_rule_that_lints_with_warnings_only() {
        let d = scratch("new");
        let dir = d.join("rules");
        let _ = run_new(
            &dir,
            "Suspicious \"PowerShell\" Use",
            "category=process_creation,product=windows",
            &["t1059.001".into(), "T1059.001".into(), "T1086".into()],
            "high",
        )
        .unwrap();
        let rule = dir.join("suspicious-powershell-use.yml");
        let text = std::fs::read_to_string(&rule).unwrap();
        assert!(text.contains("status: experimental"));
        assert!(text.contains("  - attack.t1059.001\n"));
        assert!(text.contains("level: high"));
        let date = crate::mem::time::now_iso();
        assert!(text.contains(&format!("date: {}\n", &date[..10])));
        let (m, n) = fixture_paths(&rule);
        for p in [&m, &n] {
            assert!(std::fs::read_to_string(p).unwrap().starts_with('#'));
        }
        let probs = lint_text(&rule, &text, &mut HashMap::new());
        assert!(probs.iter().all(|p| !p.error), "{:?}", probs);
        assert!(
            probs.iter().any(|p| p.message.contains("falsepositives")),
            "{:?}",
            probs
        );
        // The empty fixtures run and pass; the rule compiles and matches nothing real.
        let r = load_rule(&rule, &FieldMap::new()).unwrap();
        assert_eq!(r.title, "Suspicious \"PowerShell\" Use");
        let fx = run_fixture(
            &r,
            std::fs::read_to_string(&m).ok().as_deref(),
            std::fs::read_to_string(&n).ok().as_deref(),
        );
        assert_eq!(fx.status, "pass");
        // It refuses to overwrite.
        let again = run_new(
            &dir,
            "Suspicious PowerShell Use",
            "product=windows",
            &[],
            "low",
        );
        assert!(again.unwrap_err().contains("already exists"));
        // Bad input.
        assert!(run_new(&dir, "x", "product=windows", &["T12".into()], "low").is_err());
        assert!(run_new(&dir, "x", "product=windows", &[], "severe").is_err());
        assert!(run_new(&dir, "!!!", "product=windows", &[], "low").is_err());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn builtin_maps_are_valid_and_unique() {
        for m in &BUILTIN_MAPS {
            let mut keys = BTreeSet::new();
            for (k, v) in m.2 {
                assert!(keys.insert(*k), "{}: {} is mapped twice", m.0, k);
                assert!(!v.is_empty() && v.is_ascii());
            }
            // The printed TOML parses back to the same map.
            let parsed = parse_map(&map_toml(m)).unwrap();
            assert_eq!(parsed, builtin_map(m.0).unwrap());
            assert_eq!(parsed.len(), m.2.len());
        }
        assert!(builtin_map("ECS").is_some());
        assert!(builtin_map("nope").is_none());
        let ecs = builtin_map("ecs").unwrap();
        assert_eq!(ecs["CommandLine"], "process.command_line");
        let wz = builtin_map("wazuh").unwrap();
        assert_eq!(wz["ParentImage"], "data.win.eventdata.parentImage");
        assert!(run_maps(Some("nope")).is_err());
    }

    #[test]
    fn a_path_that_exists_beats_a_builtin_name() {
        let d = scratch("map");
        let f = d.join("ecs");
        std::fs::write(&f, "[fields]\nCommandLine = \"mine\"\n").unwrap();
        assert_eq!(load_map(Some(&f)).unwrap()["CommandLine"], "mine");
        assert_eq!(
            load_map(Some(Path::new("ecs"))).unwrap()["CommandLine"],
            "process.command_line"
        );
        let err = load_map(Some(Path::new("nosuchmap"))).unwrap_err();
        assert!(err.contains("built-in: ecs, wazuh"), "{}", err);
        let err = load_map(Some(&d.join("missing.toml"))).unwrap_err();
        assert!(err.contains("cannot read"), "{}", err);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_builtin_map_changes_what_a_rule_reads() {
        let yaml = "title: t\nlogsource: {category: process_creation}\ndetection:\n  s:\n    CommandLine|contains: evil\n  condition: s\n";
        let r = rule_map(yaml, &builtin_map("ecs").unwrap());
        assert!(r.matches(&json!({ "process": { "command_line": "run evil.exe" } })));
        assert!(!r.matches(&json!({ "CommandLine": "run evil.exe" })));
        let r = rule_map(yaml, &builtin_map("wazuh").unwrap());
        assert!(
            r.matches(&json!({ "data": { "win": { "eventdata": { "commandLine": "evil" } } } }))
        );
    }

    #[test]
    fn github_commands_are_escaped() {
        assert_eq!(gh_data("a%b\r\nc"), "a%25b%0D%0Ac");
        assert_eq!(gh_prop("a:b,c%\n"), "a%3Ab%2Cc%25%0A");
        assert_eq!(
            gh_command("error", "dir/r:1.yml", "t", "bad 100%\nnext"),
            "::error file=dir/r%3A1.yml,title=t::bad 100%25%0Anext"
        );
    }

    #[test]
    fn xml_is_escaped() {
        assert_eq!(
            xml_esc("a<b>&\"'\u{1}\tz"),
            "a&lt;b&gt;&amp;&quot;&apos;\tz"
        );
    }

    #[test]
    fn junit_for_lint_has_a_suite_per_file() {
        let files = vec![PathBuf::from("good.yml"), PathBuf::from("bad<1>.yml")];
        let all = vec![
            (
                PathBuf::from("good.yml"),
                Problem {
                    error: false,
                    message: "no level".into(),
                },
            ),
            (
                PathBuf::from("bad<1>.yml"),
                Problem {
                    error: true,
                    message: "no title & more".into(),
                },
            ),
        ];
        let x = junit_xml("indra detect lint", &lint_suites(&files, &all, false));
        assert!(x.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(x.contains("<testsuites name=\"indra detect lint\" tests=\"2\" failures=\"1\" errors=\"0\" skipped=\"0\">"));
        assert!(x.contains("<testsuite name=\"bad&lt;1&gt;.yml\""));
        assert!(x.contains(
            "<failure message=\"no title &amp; more\">error: no title &amp; more</failure>"
        ));
        assert!(x.contains("<system-out>warning: no level</system-out>"));
        assert_eq!(x.matches("<testsuite ").count(), 2);
        // --strict turns the warning into a failure.
        let x = junit_xml("l", &lint_suites(&files, &all, true));
        assert!(x.contains("failures=\"2\""));
    }

    #[test]
    fn junit_for_fixtures_groups_lines() {
        let rows = vec![
            json!({ "path": "a.yml", "status": "fail", "match_lines": 2, "nomatch_lines": 1,
                    "failures": ["match line 2 did not fire", "nomatch line 3 fired"] }),
            json!({ "path": "b.yml", "status": "pass", "match_lines": 1, "nomatch_lines": 0, "failures": [] }),
            json!({ "path": "c.yml", "status": "no fixtures" }),
            json!({ "path": "d.yml", "status": "error", "error": "bad" }),
        ];
        let x = junit_xml("indra detect test", &fixture_suites(&rows, false));
        assert!(
            x.contains("tests=\"6\" failures=\"2\" errors=\"1\" skipped=\"2\""),
            "{}",
            x
        );
        assert!(x.contains(
            "<failure message=\"match line 2 did not fire\">match line 2 did not fire</failure>"
        ));
        assert!(x.contains("<failure message=\"nomatch line 3 fired\">"));
        assert!(x.contains("<error message=\"bad\">"));
        let x = junit_xml("t", &fixture_suites(&rows, true));
        assert!(x.contains("failures=\"3\""));
    }

    #[test]
    fn pick_format_honours_the_json_alias() {
        assert_eq!(pick_format(None, false), Fmt::Text);
        assert_eq!(pick_format(None, true), Fmt::Json);
        assert_eq!(pick_format(Some("github"), false), Fmt::Github);
        assert_eq!(pick_format(Some("junit"), false), Fmt::Junit);
        assert_eq!(pick_format(Some("text"), false), Fmt::Text);
    }

    fn indicator(yaml: &str) -> Option<String> {
        indicator_only(&parse_yaml(yaml).unwrap()[0])
    }

    #[test]
    fn indicator_only_rules_are_flagged() {
        let ip = "detection:\n  s:\n    DestinationIp:\n      - 203.0.113.9\n      - '2001:db8::1'\n  condition: s\n";
        let w = indicator(ip).unwrap();
        assert!(w.contains(
            "matches only an indicator; add the behaviour or expect it to stop matching"
        ));
        assert!(w.contains("literal IP addresses"));
        let hash = "detection:\n  s:\n    Hashes|contains: 'SHA256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'\n  condition: s\n";
        assert!(indicator(hash).unwrap().contains("hashes"));
        let md5 = "detection:\n  s:\n    md5: d41d8cd98f00b204e9800998ecf8427e\n  condition: s\n";
        assert!(indicator(md5).is_some());
        let ua = "detection:\n  s:\n    c-useragent: 'curl/7.1'\n  condition: s\n";
        assert!(indicator(ua).unwrap().contains("user-agent"));
        let mixed = "detection:\n  a:\n    DestinationIp: 203.0.113.9\n  b:\n    c-useragent: x\n  condition: a or b\n";
        let w = indicator(mixed).unwrap();
        assert!(
            w.contains("a user-agent string, literal IP addresses"),
            "{}",
            w
        );
        // Behaviour present: no warning.
        let beh = "detection:\n  a:\n    DestinationIp: 203.0.113.9\n    Image|endswith: '\\\\powershell.exe'\n  condition: a\n";
        assert!(indicator(beh).is_none());
        let beh2 = "detection:\n  a:\n    DestinationIp: 203.0.113.9\n  b:\n    CommandLine|contains: x\n  condition: a and b\n";
        assert!(indicator(beh2).is_none());
        // A non-hex value under a hash field, a cidr, a keyword list: not an indicator.
        assert!(indicator("detection:\n  s:\n    md5: notahash\n  condition: s\n").is_none());
        assert!(indicator(
            "detection:\n  s:\n    DestinationIp|cidr: 10.0.0.0/8\n  condition: s\n"
        )
        .is_none());
        assert!(indicator("detection:\n  s:\n    - 203.0.113.9\n  condition: s\n").is_none());
        assert!(indicator("title: x\n").is_none());
    }

    #[test]
    fn lint_warns_on_an_indicator_only_rule_and_on_todo_placeholders() {
        let text = "title: ip\nid: 11111111-1111-4111-8111-111111111111\nstatus: test\ndescription: d\ndate: 2026-01-01\ntags: [attack.t1071]\nlogsource: {category: network_connection}\ndetection:\n  s:\n    DestinationIp: 203.0.113.9\n  condition: s\nfalsepositives: [a scanner]\nlevel: low\n";
        let p = lint_text(Path::new("/nonexistent/ip.yml"), text, &mut HashMap::new());
        assert!(!p.iter().any(|p| p.error), "{:?}", p);
        assert!(
            p.iter()
                .any(|p| !p.error && p.message.contains("matches only an indicator")),
            "{:?}",
            p
        );
        let todo = text
            .replace("DestinationIp: 203.0.113.9", "Image|endswith: x.exe")
            .replace("[a scanner]", "[TODO name it]");
        let p = lint_text(Path::new("/nonexistent/t.yml"), &todo, &mut HashMap::new());
        assert!(
            p.iter().any(|p| p.message.contains("TODO placeholder")),
            "{:?}",
            p
        );
        assert!(!p.iter().any(|p| p.message.contains("matches only")));
    }

    fn check(steps: u64, detected: u64, techs: &[&str]) -> Value {
        json!({ "summary": { "steps": steps, "detected": detected, "missed": steps - detected },
                "techniques": techs, "steps": [] })
    }

    #[test]
    fn detections_are_compared_with_the_rules() {
        let mut seen = Seen::default();
        add_detections(
            &mut seen,
            &check(3, 1, &["T1190", "T1059.001", "attack.t1003"]),
        );
        add_detections(&mut seen, &check(2, 2, &["T1190", "bogus"]));
        assert_eq!(seen.files, 2);
        assert_eq!((seen.steps, seen.detected, seen.missed), (5, 3, 2));
        assert_eq!(seen.techniques.len(), 3);
        let doc = |t: &[&str]| json!({ "title": "r", "tags": t });
        let rules = vec![
            rule_tags("a.yml", &doc(&["attack.t1059"])),
            rule_tags("b.yml", &doc(&["attack.t1003.001"])),
        ];
        let r = detections_report(&seen, &rules);
        assert_eq!(r["seen_without_rule"], json!(["T1190"]));
        assert_eq!(r["seen_parent_only"], json!(["T1059.001"]));
        assert_eq!(r["techniques_seen"], json!(["T1003", "T1059.001", "T1190"]));
        assert_eq!(r["missed"], 2);
    }

    #[test]
    fn detections_read_alert_techniques_and_step_counts() {
        // The shape src/deck/web.rs writes, with techniques only on the alerts.
        let v = json!({ "summary": null, "steps": [
            { "detected": true, "alerts": [ { "mitre": ["T1190"] } ] },
            { "detected": false, "alerts": [] } ] });
        let mut s = Seen::default();
        add_detections(&mut s, &v);
        assert_eq!((s.steps, s.detected, s.missed), (2, 1, 1));
        assert!(s.techniques.contains("T1190"));
        // No technique ids at all.
        let mut s = Seen::default();
        add_detections(&mut s, &check(1, 0, &[]));
        assert!(s.techniques.is_empty());
    }

    #[test]
    fn coverage_with_a_detection_file_end_to_end() {
        let d = scratch("cov");
        let f = d.join("detections.json");
        std::fs::write(&f, serde_json::to_string(&check(2, 1, &["T1190"])).unwrap()).unwrap();
        assert!(read_detections(&[]).unwrap().is_none());
        let s = read_detections(std::slice::from_ref(&f)).unwrap().unwrap();
        assert_eq!(s.techniques.len(), 1);
        std::fs::write(d.join("bad.json"), "[1]").unwrap();
        assert!(read_detections(&[d.join("bad.json")]).is_err());
        assert!(read_detections(&[d.join("missing.json")]).is_err());
        let _ = std::fs::remove_dir_all(d);
    }
}
