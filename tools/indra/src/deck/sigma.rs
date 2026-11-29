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
//! correlation rules, multi-document files, and modifiers such as
//! `fieldref`, `expand`, `utf16` and `wide`). Rule files and events are data:
//! nothing in them is run.

use clap::{Args, Subcommand};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---- the command line ---------------------------------------------------------------

#[derive(Args)]
#[command(
    after_help = "Fixtures sit next to each rule: for rule.yml, rule.match.jsonl holds events (one JSON object per line) that must fire it and rule.nomatch.jsonl near misses that must not. Blank lines and lines starting with # are skipped.\n\nA field map (--map FILE, TOML) renames Sigma fields to your data's:\n\n  [fields]\n  CommandLine = \"process.command_line\"\n  Image = \"process.executable\"\n\nUnsupported by design: aggregations in a condition (| count() ...), timeframe, correlation rules, multi-document rule files, and the modifiers fieldref, expand, utf16*, wide."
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
        /// Print the result as JSON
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
        /// Field map (TOML [fields] table: SigmaField = "event.field")
        #[arg(long, value_name = "FILE")]
        map: Option<PathBuf>,
        /// A rule without fixtures fails
        #[arg(long)]
        strict: bool,
        /// Print the result as JSON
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
        /// Field map (TOML [fields] table: SigmaField = "event.field")
        #[arg(long, value_name = "FILE")]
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
        /// Field map (TOML [fields] table: SigmaField = "event.field")
        #[arg(long, value_name = "FILE")]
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
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
}

pub fn run(a: DetectArgs) -> Result<ExitCode, String> {
    match a.cmd {
        DetectCmd::Lint {
            paths,
            strict,
            json,
        } => run_lint(&paths, strict, json),
        DetectCmd::Test {
            paths,
            events,
            map,
            strict,
            json,
        } => {
            let map = load_map(map.as_deref())?;
            match events {
                Some(f) => run_events(&paths, &f, &map, json),
                None => run_fixtures(&paths, &map, strict, json),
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
            json,
        } => run_coverage(&paths, &want, navigator.as_deref(), json),
    }
}

// ---- reading rules ------------------------------------------------------------------

/// Sigma field name -> the data's field name.
pub type FieldMap = HashMap<String, String>;

fn load_map(p: Option<&Path>) -> Result<FieldMap, String> {
    let Some(p) = p else {
        return Ok(FieldMap::new());
    };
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
fn parse_yaml(text: &str) -> Result<Vec<Value>, String> {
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
    if doc.get("correlation").is_some() {
        found
            .unsupported
            .push("correlation rules are not supported by indra detect".into());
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
                .push("timeframe is not supported by indra detect".into()),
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
fn lookup<'a>(v: &'a Value, path: &str, out: &mut Vec<&'a Value>) {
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

fn fixture_paths(rule: &Path) -> (PathBuf, PathBuf) {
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
        !f.is_empty() && f != "unknown" && f != "none"
    });
    if !real {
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

fn run_lint(paths: &[PathBuf], strict: bool, as_json: bool) -> Result<ExitCode, String> {
    let files = rule_files(paths)?;
    let mut ids = HashMap::new();
    let mut all = Vec::new();
    for f in &files {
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
    let errors = all.iter().filter(|(_, p)| p.error).count();
    let warnings = all.len() - errors;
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
fn jsonl(text: &str) -> Vec<(usize, Result<Value, String>)> {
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

fn run_fixtures(
    paths: &[PathBuf],
    map: &FieldMap,
    strict: bool,
    as_json: bool,
) -> Result<ExitCode, String> {
    let files = rule_files(paths)?;
    let mut rows = Vec::new();
    let mut failed = false;
    for f in &files {
        let row = match load_rule(f, map) {
            Err(e) => {
                failed = true;
                json!({ "path": f.display().to_string(), "status": "error", "error": e })
            }
            Ok(rule) => {
                let (mp, np) = fixture_paths(f);
                let read = |p: &Path| std::fs::read_to_string(p).ok();
                let (mt, nt) = (read(&mp), read(&np));
                let r = run_fixture(&rule, mt.as_deref(), nt.as_deref());
                if r.status == "fail" || (r.status == "no fixtures" && strict) {
                    failed = true;
                }
                json!({ "path": f.display().to_string(), "title": rule.title, "status": r.status,
                        "match_lines": r.matched, "nomatch_lines": r.nomatch, "failures": r.failures })
            }
        };
        rows.push(row);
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
fn read_events(text: &str) -> Result<(Vec<Value>, usize), String> {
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

fn run_events(
    paths: &[PathBuf],
    file: &str,
    map: &FieldMap,
    as_json: bool,
) -> Result<ExitCode, String> {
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
    let mut rows = Vec::new();
    let mut failed = false;
    for f in &files {
        match load_rule(f, map) {
            Err(e) => {
                failed = true;
                rows.push(json!({ "path": f.display().to_string(), "error": e }));
            }
            Ok(rule) => {
                let mut hits = 0usize;
                let mut first: Option<&Value> = None;
                for ev in &events {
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
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({ "events": events.len(), "skipped_lines": skipped, "rules": rows })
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

fn target_name(t: Target) -> &'static str {
    match t {
        Target::Lucene => "Lucene",
        Target::Splunk => "Splunk SPL",
    }
}

fn run_convert(path: &Path, target: Target, map: &FieldMap) -> Result<ExitCode, String> {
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
struct Tally {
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

    fn view(&self) -> Value {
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

fn run_backtest(o: BacktestOpts) -> Result<ExitCode, String> {
    use crate::deck::siem;
    let files = rule_files(&o.paths)?;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let s = crate::deck::config::load(crate::deck::config::LoadOptions {
        config: o.config.clone(),
        targets: Vec::new(),
        bind: None,
        read_only: true,
        cwd,
    })?;
    let cfg = s
        .siem
        .iter()
        .find(|c| c.name == o.source)
        .cloned()
        .ok_or_else(|| {
            format!(
                "no data source named '{}' (configured: {}); see `indra siem list`",
                o.source,
                s.siem
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    let now = crate::deck::engage::now();
    let from = siem::parse_time(&o.since, now)?;
    let to = match &o.until {
        Some(u) => siem::parse_time(u, now)?,
        None => now,
    };
    if to <= from {
        return Err("--until must be after --since".into());
    }
    let mut rules: Vec<(PathBuf, Result<Rule, String>)> = files
        .iter()
        .map(|f| (f.clone(), load_rule(f, &o.map)))
        .collect();
    if cfg.kind == "splunk" {
        eprintln!(
            "indra detect: backtest does not run on Splunk: indra sends only quoted terms to Splunk, by design (no pipes, no commands). Run these SPL searches in Splunk yourself (untested conversions: check them first):"
        );
        for (f, r) in &rules {
            match r {
                Ok(rule) => {
                    let mut notes = BTreeSet::new();
                    match convert(rule, Target::Splunk, &mut notes) {
                        Ok(q) => println!("# {}\n{}\n", f.display(), q),
                        Err(e) => println!("# {}: cannot convert: {}\n", f.display(), e),
                    }
                }
                Err(e) => println!("# {}: {}\n", f.display(), e),
            }
        }
        return Ok(ExitCode::FAILURE);
    }
    let mut failed = false;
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
        });
        for ((f, r), t) in rules.drain(..).zip(tallies) {
            match r {
                Ok(rule) => out.push((f, rule.title, Ok(t))),
                Err(e) => out.push((f, String::new(), Err(e))),
            }
        }
    } else {
        let src = siem::source(&s, &o.source)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let limit = o.limit.clamp(1, 2000);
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
    for (_, _, r) in &out {
        if r.is_err() {
            failed = true;
        }
    }
    if o.json {
        let rows: Vec<Value> = out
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
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({ "source": cfg.name, "kind": cfg.kind, "from": from, "to": to,
                "skipped_lines": skipped_lines, "rules": rows })
            )
            .unwrap_or_default()
        );
    } else {
        println!(
            "{} ({}) from {} to {}",
            cfg.name,
            cfg.kind,
            crate::mem::time::format_unix(from),
            crate::mem::time::format_unix(to)
        );
        for (f, title, r) in &out {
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
        if skipped_lines > 0 {
            println!("\n{} line(s) skipped: not JSON objects", skipped_lines);
        }
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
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

fn run_coverage(
    paths: &[PathBuf],
    want: &[String],
    navigator: Option<&Path>,
    as_json: bool,
) -> Result<ExitCode, String> {
    let files = rule_files(paths)?;
    let wants: Vec<String> = want
        .iter()
        .filter(|w| !w.trim().is_empty())
        .map(|w| normalize_want(w))
        .collect::<Result<BTreeSet<_>, _>>()?
        .into_iter()
        .collect();
    let mut rules = Vec::new();
    let mut unreadable = 0;
    for f in &files {
        let doc = std::fs::read_to_string(f)
            .map_err(|e| e.to_string())
            .and_then(|t| parse_yaml(&t))
            .map(|d| d.into_iter().next());
        match doc {
            Ok(Some(d)) if d.is_object() => rules.push(rule_tags(&f.display().to_string(), &d)),
            Ok(_) => {
                unreadable += 1;
                eprintln!("{}: not a Sigma rule, skipped", f.display());
            }
            Err(e) => {
                unreadable += 1;
                eprintln!("{}: skipped: {}", f.display(), e);
            }
        }
    }
    let (report, layer) = coverage(&rules, &wants);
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
    }
    Ok(if unreadable > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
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
        assert!(c.found.unsupported[0].contains("correlation"));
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
        // A correlation rule is a warning, not a pile of errors.
        let p = lint_str("title: c\nid: 0b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d\ncorrelation:\n  type: event_count\n");
        assert!(has(&p, false, "correlation rules are not supported"));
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
}
