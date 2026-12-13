//! Sigma correlation rules for `indra detect`: `event_count`, `value_count`,
//! `temporal` and `temporal_ordered`.
//!
//! A correlation rule is a YAML document with a `correlation:` map (`type`,
//! `rules`, `group-by`, `timespan`, `condition`) that refers to base rules by
//! their `name` or `id`. Base rules are found among the paths given on the
//! command line, in other files or in the same multi-document file (documents
//! separated by `---`). Nothing here runs a query: the evaluation is a pure
//! function over matched events, so it works the same on fixtures, on a log
//! sample and on a `files` data source.
//!
//! Window semantics (see `evaluate`): per group, a window starts at each
//! matching event and holds every event strictly less than `timespan` later
//! (a half-open window `[t, t + timespan)`). The correlation fires when the
//! window satisfies the condition, and a run of overlapping satisfying windows
//! is one burst, reported once. Sorting makes it O(n log n).
//!
//! Not supported, and reported by name: `aliases`, nested correlations (a
//! correlation that refers to a correlation), month and year timespans.

use crate::deck::sigma::{self, FieldMap, Rule};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Event fields tried, in order, for the time of an event.
const TIME_FIELDS: [&str; 5] = ["@timestamp", "timestamp", "_time", "time", "ts"];

// ---- the correlation document ---------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    EventCount,
    ValueCount,
    Temporal,
    TemporalOrdered,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::EventCount => "event_count",
            Kind::ValueCount => "value_count",
            Kind::Temporal => "temporal",
            Kind::TemporalOrdered => "temporal_ordered",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Cmp {
    Gte,
    Gt,
    Lte,
    Lt,
    Eq,
}

impl Cmp {
    fn holds(self, have: u64, n: u64) -> bool {
        match self {
            Cmp::Gte => have >= n,
            Cmp::Gt => have > n,
            Cmp::Lte => have <= n,
            Cmp::Lt => have < n,
            Cmp::Eq => have == n,
        }
    }
}

/// A validated correlation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Correlation {
    pub kind: Kind,
    /// Names or ids of the base rules.
    pub rules: Vec<String>,
    pub group_by: Vec<String>,
    pub timespan_ms: u64,
    pub timespan: String,
    pub cmp: Cmp,
    pub n: u64,
    /// value_count: the field whose distinct values are counted.
    pub field: Option<String>,
}

/// What `parse` found in one correlation document.
#[derive(Debug, Default)]
pub(crate) struct Parsed {
    pub corr: Option<Correlation>,
    /// The rule references as written, even when the document is invalid.
    pub refs: Vec<String>,
    pub errors: Vec<String>,
    /// Valid Sigma that indra detect does not do.
    pub unsupported: Vec<String>,
    pub warnings: Vec<String>,
}

/// `30s`, `5m`, `1h`, `1d`, `2w` as milliseconds.
pub(crate) fn parse_timespan(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    let unit = &t[digits.len()..];
    if digits.is_empty() {
        return Err(format!(
            "timespan {:?} is not a number and a unit (30s, 5m, 1h, 1d)",
            s
        ));
    }
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("timespan {:?} is too large", s))?;
    let secs: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        "M" | "y" => {
            return Err(format!(
                "timespan {:?}: months and years are not supported (use days)",
                s
            ))
        }
        _ => {
            return Err(format!(
                "timespan {:?} needs a unit: s, m, h, d or w (30s, 5m, 1h, 1d)",
                s
            ))
        }
    };
    if n == 0 {
        return Err(format!("timespan {:?} must be more than zero", s));
    }
    n.checked_mul(secs)
        .and_then(|x| x.checked_mul(1000))
        .ok_or_else(|| format!("timespan {:?} is too large", s))
}

fn strings(v: &Value) -> Option<Vec<String>> {
    v.as_array()?
        .iter()
        .map(|x| x.as_str().map(|s| s.trim().to_string()))
        .collect()
}

/// Validate a correlation document (one with a `correlation` key).
pub(crate) fn parse(doc: &Value) -> Parsed {
    let mut p = Parsed::default();
    let Some(c) = doc.get("correlation").and_then(Value::as_object) else {
        p.errors
            .push("correlation must be a map (type, rules, group-by, timespan, condition)".into());
        return p;
    };
    for k in c.keys() {
        match k.as_str() {
            "type" | "rules" | "group-by" | "timespan" | "condition" | "generate" => {}
            "aliases" => p
                .unsupported
                .push("correlation aliases are not supported by indra detect".into()),
            other => p
                .warnings
                .push(format!("unknown correlation key `{}` is ignored", other)),
        }
    }
    let kind = match c.get("type").and_then(Value::as_str).map(str::trim) {
        Some("event_count") => Some(Kind::EventCount),
        Some("value_count") => Some(Kind::ValueCount),
        Some("temporal") => Some(Kind::Temporal),
        Some("temporal_ordered") => Some(Kind::TemporalOrdered),
        Some(other) => {
            p.errors.push(format!(
                "correlation type {:?} is not one of event_count, value_count, temporal, temporal_ordered",
                other
            ));
            None
        }
        None => {
            p.errors.push(
                "correlation has no type (event_count, value_count, temporal, temporal_ordered)"
                    .into(),
            );
            None
        }
    };
    let rules = match c.get("rules") {
        None => {
            p.errors
                .push("correlation has no rules (a list of base rule names or ids)".into());
            vec![]
        }
        Some(v) => match strings(v) {
            Some(r) if !r.is_empty() && r.iter().all(|x| !x.is_empty()) => r,
            _ => {
                p.errors.push(
                    "correlation rules must be a non-empty list of base rule names or ids".into(),
                );
                vec![]
            }
        },
    };
    p.refs = rules.clone();
    if let Some(k) = kind {
        let mut seen = BTreeSet::new();
        for r in &rules {
            if !seen.insert(r.to_ascii_lowercase()) {
                p.errors
                    .push(format!("rule `{}` is listed twice in rules", r));
            }
        }
        if matches!(k, Kind::Temporal | Kind::TemporalOrdered) && rules.len() < 2 {
            p.errors.push(format!(
                "a {} correlation needs at least two rules",
                k.name()
            ));
        }
    }
    let group_by = match c.get("group-by") {
        None => vec![],
        Some(v) => match strings(v) {
            Some(g) if g.iter().all(|x| !x.is_empty()) => g,
            _ => {
                p.errors
                    .push("group-by must be a list of field names".into());
                vec![]
            }
        },
    };
    let (timespan_ms, timespan) = match c.get("timespan") {
        None => {
            p.errors
                .push("correlation has no timespan (30s, 5m, 1h, 1d)".into());
            (0, String::new())
        }
        Some(v) => match v
            .as_str()
            .map(String::from)
            .or_else(|| v.as_u64().map(|n| n.to_string()))
        {
            Some(s) => match parse_timespan(&s) {
                Ok(ms) => (ms, s.trim().to_string()),
                Err(e) => {
                    p.errors.push(e);
                    (0, String::new())
                }
            },
            None => {
                p.errors.push("timespan must be a string such as 5m".into());
                (0, String::new())
            }
        },
    };
    let mut cmp_n: Option<(Cmp, u64)> = None;
    let mut field: Option<String> = None;
    match c.get("condition") {
        None => {
            if matches!(kind, Some(Kind::EventCount) | Some(Kind::ValueCount)) {
                p.errors.push(
                    "correlation has no condition (for example gte: 5; value_count also needs field:)"
                        .into(),
                );
            }
        }
        Some(Value::Object(m)) => {
            let mut ops = Vec::new();
            for (k, v) in m {
                match k.as_str() {
                    "field" => match v.as_str().map(str::trim) {
                        Some(f) if !f.is_empty() => field = Some(f.to_string()),
                        _ => p
                            .errors
                            .push("condition field must be a field name".into()),
                    },
                    "gte" | "gt" | "lte" | "lt" | "eq" => ops.push((k.as_str(), v)),
                    other => p.errors.push(format!(
                        "condition key `{}` is not one of gte, gt, lte, lt, eq, field",
                        other
                    )),
                }
            }
            match ops.as_slice() {
                [] => {
                    if matches!(kind, Some(Kind::EventCount) | Some(Kind::ValueCount)) {
                        p.errors.push(
                            "condition needs one of gte, gt, lte, lt, eq with a number".into(),
                        );
                    }
                }
                [(op, v)] => match v.as_u64() {
                    Some(n) => {
                        let cmp = match *op {
                            "gte" => Cmp::Gte,
                            "gt" => Cmp::Gt,
                            "lte" => Cmp::Lte,
                            "lt" => Cmp::Lt,
                            _ => Cmp::Eq,
                        };
                        cmp_n = Some((cmp, n));
                    }
                    None => p.errors.push(format!(
                        "condition {} must be a whole number of 0 or more",
                        op
                    )),
                },
                _ => p
                    .errors
                    .push("condition takes only one of gte, gt, lte, lt, eq".into()),
            }
        }
        Some(_) => p.errors.push(
            "condition must be a map such as {gte: 5} (the `| count() > 5` text form is not a correlation condition)"
                .into(),
        ),
    }
    match kind {
        Some(Kind::ValueCount) if field.is_none() => p.errors.push(
            "a value_count condition needs `field:` (the field whose distinct values are counted)"
                .into(),
        ),
        Some(Kind::EventCount) if field.is_some() => p
            .errors
            .push("condition field is only for value_count".into()),
        Some(Kind::Temporal) | Some(Kind::TemporalOrdered)
            if cmp_n.is_some() || field.is_some() =>
        {
            p.warnings.push(
                "a temporal correlation fires when every rule matched in the timespan; its condition is ignored"
                    .into(),
            );
        }
        _ => {}
    }
    if matches!(kind, Some(Kind::EventCount) | Some(Kind::ValueCount)) {
        if let Some((cmp, _)) = cmp_n {
            if matches!(cmp, Cmp::Lte | Cmp::Lt | Cmp::Eq) {
                p.warnings.push(
                    "lte, lt and eq are evaluated on windows that start at a matching event, so a group with no matching event never fires"
                        .into(),
                );
            }
        }
    }
    if p.errors.is_empty() && p.unsupported.is_empty() {
        if let Some(kind) = kind {
            let (cmp, n) = cmp_n.unwrap_or((Cmp::Gte, 1));
            p.corr = Some(Correlation {
                kind,
                rules,
                group_by,
                timespan_ms,
                timespan,
                cmp,
                n,
                field,
            });
        }
    }
    p
}

// ---- the window evaluation (pure) -----------------------------------------------------

/// One event that matched at least one base rule.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Obs {
    /// Unix milliseconds.
    pub ts: u64,
    /// The group-by values, in group-by order.
    pub group: Vec<String>,
    /// Indexes (into the correlation's rules) of the base rules it matched.
    pub matched: Vec<usize>,
    /// value_count: the value of the counted field.
    pub value: Option<String>,
}

/// One burst: the window start (first event) and end (last event), and the
/// largest count (events, distinct values, or rules) seen in it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Firing {
    pub group: Vec<String>,
    pub count: u64,
    pub start: u64,
    pub end: u64,
}

struct Window {
    start: u64,
    end: u64,
    count: u64,
}

/// Overlapping windows (in start order) are one burst.
fn bursts(ws: Vec<Window>) -> Vec<Window> {
    let mut out: Vec<Window> = Vec::new();
    for w in ws {
        match out.last_mut() {
            Some(last) if w.start <= last.end => {
                last.end = last.end.max(w.end);
                last.count = last.count.max(w.count);
            }
            _ => out.push(w),
        }
    }
    out
}

fn threshold_windows(c: &Correlation, ev: &[&Obs]) -> Vec<Window> {
    let distinct = c.kind == Kind::ValueCount;
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let mut j = 0usize;
    let mut out = Vec::new();
    for i in 0..ev.len() {
        while j < ev.len() && ev[j].ts - ev[i].ts < c.timespan_ms {
            if distinct {
                if let Some(v) = &ev[j].value {
                    *seen.entry(v.as_str()).or_default() += 1;
                }
            }
            j += 1;
        }
        let count = if distinct {
            seen.len() as u64
        } else {
            (j - i) as u64
        };
        if c.cmp.holds(count, c.n) {
            out.push(Window {
                start: ev[i].ts,
                end: ev[j - 1].ts,
                count,
            });
        }
        if distinct {
            if let Some(v) = &ev[i].value {
                if let Some(n) = seen.get_mut(v.as_str()) {
                    *n -= 1;
                    if *n == 0 {
                        seen.remove(v.as_str());
                    }
                }
            }
        }
    }
    out
}

fn temporal_windows(c: &Correlation, ev: &[&Obs]) -> Vec<Window> {
    let k = c.rules.len();
    let mut have = vec![0usize; k];
    let mut present = 0usize;
    let mut j = 0usize;
    let mut out = Vec::new();
    for i in 0..ev.len() {
        while j < ev.len() && ev[j].ts - ev[i].ts < c.timespan_ms {
            for &r in &ev[j].matched {
                if have[r] == 0 {
                    present += 1;
                }
                have[r] += 1;
            }
            j += 1;
        }
        if present == k {
            out.push(Window {
                start: ev[i].ts,
                end: ev[j - 1].ts,
                count: (j - i) as u64,
            });
        }
        for &r in &ev[i].matched {
            have[r] -= 1;
            if have[r] == 0 {
                present -= 1;
            }
        }
    }
    out
}

fn ordered_windows(c: &Correlation, ev: &[&Obs]) -> Vec<Window> {
    let k = c.rules.len();
    let mut pos: Vec<Vec<usize>> = vec![Vec::new(); k];
    for (i, e) in ev.iter().enumerate() {
        for &r in &e.matched {
            pos[r].push(i);
        }
    }
    let mut out = Vec::new();
    'starts: for &i in &pos[0] {
        let mut cur = i;
        for p in pos.iter().skip(1) {
            let at = p.partition_point(|&x| x <= cur);
            match p.get(at) {
                Some(&next) => cur = next,
                // No later event matches this rule, so no later start can finish either.
                None => break 'starts,
            }
        }
        if ev[cur].ts - ev[i].ts < c.timespan_ms {
            out.push(Window {
                start: ev[i].ts,
                end: ev[cur].ts,
                count: k as u64,
            });
        }
    }
    out
}

/// Every burst of every group where the correlation fires, in start order.
/// Events are ordered by time (ties keep their input order).
pub(crate) fn evaluate(c: &Correlation, obs: &[Obs]) -> Vec<Firing> {
    let mut groups: BTreeMap<&[String], Vec<usize>> = BTreeMap::new();
    for (i, o) in obs.iter().enumerate() {
        groups.entry(o.group.as_slice()).or_default().push(i);
    }
    let mut out = Vec::new();
    for (g, mut idx) in groups {
        idx.sort_by_key(|&i| obs[i].ts);
        let ev: Vec<&Obs> = idx.iter().map(|&i| &obs[i]).collect();
        let ws = match c.kind {
            Kind::EventCount | Kind::ValueCount => threshold_windows(c, &ev),
            Kind::Temporal => temporal_windows(c, &ev),
            Kind::TemporalOrdered => ordered_windows(c, &ev),
        };
        for w in bursts(ws) {
            out.push(Firing {
                group: g.to_vec(),
                count: w.count,
                start: w.start,
                end: w.end,
            });
        }
    }
    out.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.group.cmp(&b.group)));
    out
}

// ---- event time and fields ---------------------------------------------------------------

fn time_of(v: &Value) -> Option<u64> {
    let secs_or_ms = |x: f64| -> Option<u64> {
        if !x.is_finite() || x <= 0.0 {
            None
        } else if x < 1e11 {
            Some((x * 1000.0) as u64)
        } else {
            Some(x as u64)
        }
    };
    match v {
        Value::Number(n) => secs_or_ms(n.as_f64()?),
        Value::String(s) => crate::deck::siem::parse_iso(s)
            .or_else(|| s.trim().parse::<f64>().ok().and_then(secs_or_ms)),
        _ => None,
    }
}

/// The event's time in Unix milliseconds: the first of `@timestamp`,
/// `timestamp`, `_time`, `time`, `ts` that holds a time (ISO 8601, or Unix
/// seconds or milliseconds).
pub(crate) fn event_time(ev: &Value) -> Option<u64> {
    for k in TIME_FIELDS {
        let mut out = Vec::new();
        sigma::lookup(ev, k, &mut out);
        if let Some(t) = out.first().and_then(|v| time_of(v)) {
            return Some(t);
        }
    }
    None
}

fn field_text(ev: &Value, field: &str) -> Option<String> {
    let mut out = Vec::new();
    sigma::lookup(ev, field, &mut out);
    match out.first()? {
        Value::Null | Value::Array(_) | Value::Object(_) => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn iso(ms: u64) -> String {
    crate::mem::time::format_unix(ms / 1000)
}

// ---- the rule set ------------------------------------------------------------------------

struct Base {
    name: Option<String>,
    id: Option<String>,
    title: String,
    rule: Result<Rule, String>,
}

/// One problem with a correlation document. `lint` ones are shown by
/// `detect lint`; `blocking` ones stop the correlation from running.
struct Issue {
    error: bool,
    blocking: bool,
    lint: bool,
    msg: String,
}

struct Corr {
    path: PathBuf,
    title: String,
    c: Option<Correlation>,
    issues: Vec<Issue>,
    /// The base rules, in the order of `c.rules`; set when it can run.
    rules: Vec<Rule>,
    group_fields: Vec<String>,
    value_field: Option<String>,
}

/// Events seen by one correlation.
#[derive(Default)]
struct Acc {
    obs: Vec<Obs>,
    events: usize,
    no_time: usize,
    no_group: usize,
}

impl Corr {
    fn runnable(&self) -> bool {
        self.c.is_some() && !self.issues.iter().any(|i| i.blocking)
    }

    fn why_not(&self) -> String {
        self.issues
            .iter()
            .filter(|i| i.blocking)
            .map(|i| i.msg.clone())
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Feed one event (`ts`: its time in ms, if known).
    fn observe(&self, acc: &mut Acc, ev: &Value, ts: Option<u64>) {
        let Some(c) = &self.c else {
            return;
        };
        let matched: Vec<usize> = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.matches(ev))
            .map(|(i, _)| i)
            .collect();
        if matched.is_empty() {
            return;
        }
        acc.events += 1;
        let Some(ts) = ts else {
            acc.no_time += 1;
            return;
        };
        let group: Option<Vec<String>> = self
            .group_fields
            .iter()
            .map(|f| field_text(ev, f))
            .collect();
        let Some(group) = group else {
            acc.no_group += 1;
            return;
        };
        let value = match (&self.value_field, c.kind) {
            (Some(f), Kind::ValueCount) => match field_text(ev, f) {
                Some(v) => Some(v),
                None => return,
            },
            _ => None,
        };
        acc.obs.push(Obs {
            ts,
            group,
            matched,
            value,
        });
    }

    fn firings(&self, acc: &Acc) -> Vec<Firing> {
        self.c
            .as_ref()
            .map(|c| evaluate(c, &acc.obs))
            .unwrap_or_default()
    }

    fn firing_json(&self, f: &Firing) -> Value {
        let mut g = Map::new();
        for (k, v) in self.c.iter().flat_map(|c| c.group_by.iter()).zip(&f.group) {
            g.insert(k.clone(), json!(v));
        }
        json!({ "group": g, "count": f.count, "start": iso(f.start), "end": iso(f.end) })
    }

    /// `count`'s unit for messages.
    fn row_base(&self) -> Value {
        let kind = self.c.as_ref().map(|c| c.kind.name()).unwrap_or("");
        json!({ "path": self.path.display().to_string(), "title": self.title, "type": kind })
    }

    fn result_row(&self, acc: &Acc) -> Value {
        let mut row = self.row_base();
        if !self.runnable() {
            row["error"] = json!(self.why_not());
            return row;
        }
        let f = self.firings(acc);
        row["firings"] = json!(f.len());
        row["events_matched"] = json!(acc.events);
        row["skipped_no_time"] = json!(acc.no_time);
        row["skipped_no_group_field"] = json!(acc.no_group);
        row["first"] = f
            .first()
            .map(|x| self.firing_json(x))
            .unwrap_or(Value::Null);
        row
    }
}

fn to_yaml(doc: &Value) -> String {
    serde_yaml_ng::to_string(doc).unwrap_or_default()
}

fn s_of(doc: &Value, k: &str) -> Option<String> {
    doc.get(k)
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// The base rules and correlation rules among some rule files.
pub(crate) struct Set {
    corrs: Vec<Corr>,
    accs: Vec<Acc>,
}

impl Set {
    pub(crate) fn load(files: &[PathBuf], map: &FieldMap) -> Set {
        let mut bases: Vec<Base> = Vec::new();
        let mut raw: Vec<(PathBuf, Value)> = Vec::new();
        for f in files {
            let Ok(text) = std::fs::read_to_string(f) else {
                continue;
            };
            let Ok(docs) = sigma::parse_yaml(&text) else {
                continue;
            };
            if docs.iter().any(|d| d.get("action").is_some()) {
                continue;
            }
            for d in docs {
                if !d.is_object() {
                    continue;
                }
                if d.get("correlation").is_some() {
                    raw.push((f.clone(), d));
                } else if d.get("detection").is_some() {
                    bases.push(Base {
                        name: s_of(&d, "name"),
                        id: s_of(&d, "id"),
                        title: s_of(&d, "title").unwrap_or_default(),
                        rule: sigma::load_rule_text(&to_yaml(&d), map),
                    });
                }
            }
        }
        let corr_keys: Vec<(Option<String>, Option<String>)> = raw
            .iter()
            .map(|(_, d)| (s_of(d, "name"), s_of(d, "id")))
            .collect();
        let hits = |name: &Option<String>, id: &Option<String>, r: &str| {
            name.as_deref() == Some(r)
                || id
                    .as_deref()
                    .map(|i| i.eq_ignore_ascii_case(r))
                    .unwrap_or(false)
        };
        let mapped = |f: &String| map.get(f).cloned().unwrap_or_else(|| f.clone());
        let mut corrs = Vec::new();
        for (path, d) in &raw {
            let parsed = parse(d);
            let mut issues: Vec<Issue> = Vec::new();
            let mut push = |error: bool, blocking: bool, msg: String| {
                issues.push(Issue {
                    error,
                    blocking,
                    lint: true,
                    msg,
                })
            };
            for e in &parsed.errors {
                push(true, true, e.clone());
            }
            for u in &parsed.unsupported {
                push(false, true, u.clone());
            }
            for w in &parsed.warnings {
                push(false, false, w.clone());
            }
            let mut rules = Vec::new();
            let mut hard = false;
            {
                for r in &parsed.refs {
                    if let Some(b) = bases.iter().find(|b| hits(&b.name, &b.id, r)) {
                        match &b.rule {
                            Ok(rule) => rules.push(rule.clone()),
                            Err(e) => {
                                hard = true;
                                issues.push(Issue {
                                    error: true,
                                    blocking: true,
                                    lint: false,
                                    msg: format!(
                                        "base rule `{}` ({}) cannot run: {}",
                                        r, b.title, e
                                    ),
                                });
                            }
                        }
                    } else if corr_keys.iter().any(|(n, i)| hits(n, i, r)) {
                        hard = true;
                        issues.push(Issue {
                            error: false,
                            blocking: true,
                            lint: true,
                            msg: format!(
                                "rule `{}` is a correlation rule: nested correlations are not supported by indra detect",
                                r
                            ),
                        });
                    } else {
                        hard = true;
                        issues.push(Issue {
                            error: true,
                            blocking: true,
                            lint: true,
                            msg: format!(
                                "rule `{}` is not among the rule files given (a base rule is found by its name or id)",
                                r
                            ),
                        });
                    }
                }
            }
            let (group_fields, value_field) = match &parsed.corr {
                Some(c) => (
                    c.group_by.iter().map(mapped).collect(),
                    c.field.as_ref().map(mapped),
                ),
                None => (vec![], None),
            };
            corrs.push(Corr {
                path: path.clone(),
                title: s_of(d, "title").unwrap_or_default(),
                c: parsed.corr,
                issues,
                rules: if hard { vec![] } else { rules },
                group_fields,
                value_field,
            });
        }
        let accs = corrs.iter().map(|_| Acc::default()).collect();
        Set { corrs, accs }
    }

    /// Does this file hold a correlation rule?
    pub(crate) fn has_correlation(&self, path: &Path) -> bool {
        self.corrs.iter().any(|c| c.path == path)
    }

    /// Is there any correlation rule at all?
    pub(crate) fn is_empty(&self) -> bool {
        self.corrs.is_empty()
    }

    /// Feed one event of a live pass (`detect backtest` on a files source).
    pub(crate) fn observe(&mut self, ev: &Value, ts_ms: u64) {
        let ts = if ts_ms != 0 {
            Some(ts_ms)
        } else {
            event_time(ev)
        };
        for (c, a) in self.corrs.iter().zip(self.accs.iter_mut()) {
            if c.runnable() {
                c.observe(a, ev, ts);
            }
        }
    }

    /// One row per correlation from what `observe` was fed.
    pub(crate) fn rows(&self) -> Vec<Value> {
        self.corrs
            .iter()
            .zip(&self.accs)
            .map(|(c, a)| c.result_row(a))
            .collect()
    }

    /// Run every correlation over a sample of events (`detect test --events`).
    pub(crate) fn events_rows(&self, events: &[Value]) -> Vec<Value> {
        self.corrs
            .iter()
            .map(|c| {
                let mut acc = Acc::default();
                if c.runnable() {
                    for ev in events {
                        c.observe(&mut acc, ev, event_time(ev));
                    }
                }
                c.result_row(&acc)
            })
            .collect()
    }

    /// Fixture results for the correlations in one file, shaped like
    /// `detect test` rows. The fixtures are `X.match.jsonl` and
    /// `X.nomatch.jsonl`: each is one event sequence.
    pub(crate) fn fixture_rows(&self, file: &Path) -> Vec<Value> {
        let (mp, np) = sigma::fixture_paths(file);
        let (mt, nt) = (
            std::fs::read_to_string(mp).ok(),
            std::fs::read_to_string(np).ok(),
        );
        self.corrs
            .iter()
            .filter(|c| c.path == file)
            .map(|c| {
                let mut row = c.row_base();
                if !c.runnable() {
                    row["status"] = json!("error");
                    row["error"] = json!(c.why_not());
                    return row;
                }
                if mt.is_none() && nt.is_none() {
                    row["status"] = json!("no fixtures");
                    row["match_lines"] = json!(0);
                    row["nomatch_lines"] = json!(0);
                    row["failures"] = json!([]);
                    return row;
                }
                let mut failures: Vec<String> = Vec::new();
                let mut counts = [0usize; 2];
                for (i, (text, want, label)) in [(&mt, true, "match"), (&nt, false, "nomatch")]
                    .into_iter()
                    .enumerate()
                {
                    let Some(text) = text else {
                        continue;
                    };
                    let mut acc = Acc::default();
                    for (line, v) in sigma::jsonl(text) {
                        counts[i] += 1;
                        match v {
                            Ok(ev) => match event_time(&ev) {
                                Some(t) => c.observe(&mut acc, &ev, Some(t)),
                                None => failures.push(format!(
                                    "{} line {}: no time (looked for {})",
                                    label,
                                    line,
                                    TIME_FIELDS.join(", ")
                                )),
                            },
                            Err(e) => failures.push(format!("{} line {}: {}", label, line, e)),
                        }
                    }
                    let fired = c.firings(&acc);
                    if want && fired.is_empty() {
                        failures.push(if counts[i] == 0 {
                            "match sequence is empty".to_string()
                        } else {
                            "match sequence did not fire the correlation".to_string()
                        });
                    }
                    if !want {
                        if let Some(f) = fired.first() {
                            failures.push(format!(
                                "nomatch sequence fired the correlation (group {}, count {})",
                                f.group.join(","),
                                f.count
                            ));
                        }
                    }
                }
                row["status"] = json!(if failures.is_empty() { "pass" } else { "fail" });
                row["match_lines"] = json!(counts[0]);
                row["nomatch_lines"] = json!(counts[1]);
                row["failures"] = json!(failures);
                row
            })
            .collect()
    }

    /// Problems for `detect lint`, per file: (path, is error, message).
    pub(crate) fn lint(&self) -> Vec<(PathBuf, bool, String)> {
        let mut out = Vec::new();
        for c in &self.corrs {
            let label = if self.corrs.iter().filter(|x| x.path == c.path).count() > 1 {
                format!("{}: ", c.title)
            } else {
                String::new()
            };
            for i in c.issues.iter().filter(|i| i.lint) {
                out.push((c.path.clone(), i.error, format!("{}{}", label, i.msg)));
            }
        }
        out
    }

    /// The base rules a correlation file refers to, by title (for convert).
    fn refs_of(&self, file: &Path) -> Vec<String> {
        self.corrs
            .iter()
            .filter(|c| c.path == file)
            .flat_map(|c| c.c.iter().flat_map(|c| c.rules.clone()))
            .collect()
    }
}

// ---- hooks used by sigma.rs --------------------------------------------------------------

/// The YAML documents of a multi-document file that holds a correlation
/// rule (and no `action:`), each as its own text. None for any other file.
fn split_correlation_file(text: &str) -> Option<Vec<(String, String)>> {
    let docs = sigma::parse_yaml(text).ok()?;
    if docs.len() < 2
        || docs.iter().any(|d| d.get("action").is_some())
        || !docs.iter().any(|d| d.get("correlation").is_some())
    {
        return None;
    }
    Some(
        docs.iter()
            .enumerate()
            .map(|(i, d)| {
                let label = s_of(d, "title").unwrap_or_else(|| format!("document {}", i + 1));
                (label, to_yaml(d))
            })
            .collect(),
    )
}

/// Lint a multi-document file with a correlation rule: each document is
/// linted on its own (`one`: text -> problems), and the fixtures are checked
/// once for the file. None when the file is not such a file.
pub(crate) fn lint_multi(
    path: &Path,
    text: &str,
    mut one: impl FnMut(&str) -> Vec<(bool, String)>,
) -> Option<Vec<(bool, String)>> {
    let parts = split_correlation_file(text)?;
    let mut out = Vec::new();
    for (label, t) in &parts {
        for (error, msg) in one(t) {
            if msg.starts_with("no fixtures") {
                continue;
            }
            out.push((error, format!("{}: {}", label, msg)));
        }
    }
    let (m, n) = sigma::fixture_paths(path);
    if !m.is_file() && !n.is_file() {
        let name = |p: &Path| {
            p.file_name()
                .map(|x| x.to_string_lossy().to_string())
                .unwrap_or_default()
        };
        out.push((false, format!("no fixtures ({} or {})", name(&m), name(&n))));
    }
    Some(out)
}

/// For files with a correlation rule, the documents after the first one
/// (the first is read by `coverage` already), as (path, document).
pub(crate) fn extra_docs(files: &[PathBuf]) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        let Ok(docs) = sigma::parse_yaml(&text) else {
            continue;
        };
        if docs.len() < 2
            || docs.iter().any(|d| d.get("action").is_some())
            || !docs.iter().any(|d| d.get("correlation").is_some())
        {
            continue;
        }
        for d in docs.into_iter().skip(1).filter(Value::is_object) {
            out.push((f.display().to_string(), d));
        }
    }
    out
}

/// Base rules written inside a correlation file (multi-document), as
/// (label, rule) for `detect backtest`, which runs them like any base rule.
pub(crate) fn inline_rules(
    files: &[PathBuf],
    map: &FieldMap,
) -> Vec<(PathBuf, Result<Rule, String>)> {
    let mut out = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        let Some(parts) = split_correlation_file(&text) else {
            continue;
        };
        for (label, t) in parts {
            if t.contains("\ncorrelation:") || t.starts_with("correlation:") {
                continue;
            }
            out.push((
                PathBuf::from(format!("{} ({})", f.display(), label)),
                sigma::load_rule_text(&t, map),
            ));
        }
    }
    out
}

/// `detect convert` on a correlation rule: print the base rules' queries and
/// refuse. None when the file holds no correlation rule.
pub(crate) fn convert(
    path: &Path,
    target: sigma::Target,
    map: &FieldMap,
) -> Option<Result<ExitCode, String>> {
    let mut files = vec![path.to_path_buf()];
    let own = std::fs::canonicalize(path).ok();
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let mut sib: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .map(|e| e == "yml" || e == "yaml")
                        .unwrap_or(false)
                    && std::fs::canonicalize(p).ok() != own
            })
            .collect();
        sib.sort();
        files.extend(sib);
    }
    let base = base_queries(path, &files, target, map)?;
    for b in &base {
        match b {
            BaseQuery::Query { rule, file, query } => {
                println!("# base rule {} ({})\n{}\n", rule, file.display(), query)
            }
            BaseQuery::CannotConvert { rule, error } => {
                println!("# base rule {}: cannot convert: {}\n", rule, error)
            }
            BaseQuery::CannotLoad { rule, error } => println!("# base rule {}: {}\n", rule, error),
        }
    }
    Some(Err(format!("{}: {}", path.display(), NOT_CONVERTED)))
}

/// Why a correlation rule has no query of its own.
pub(crate) const NOT_CONVERTED: &str = "a correlation rule is not converted to a query: build the threshold (counting, grouping and timespan) in your SIEM's own rule type, using the base rule queries above";

/// One base rule of a correlation rule, as a query (for `detect convert`).
pub(crate) enum BaseQuery {
    Query {
        rule: String,
        file: PathBuf,
        query: String,
    },
    CannotConvert {
        rule: String,
        error: String,
    },
    CannotLoad {
        rule: String,
        error: String,
    },
}

/// The queries of the base rules a correlation rule in `path` refers to,
/// found among `files` (which hold `path` itself). None when `path` holds
/// no correlation rule.
pub(crate) fn base_queries(
    path: &Path,
    files: &[PathBuf],
    target: sigma::Target,
    map: &FieldMap,
) -> Option<Vec<BaseQuery>> {
    let set = Set::load(files, map);
    if !set.has_correlation(path) {
        return None;
    }
    let refs = set.refs_of(path);
    let mut out = Vec::new();
    // Re-read the base rules to make their queries.
    for r in &refs {
        for f in files {
            let Ok(text) = std::fs::read_to_string(f) else {
                continue;
            };
            let Ok(docs) = sigma::parse_yaml(&text) else {
                continue;
            };
            if docs.iter().any(|d| d.get("action").is_some()) {
                continue;
            }
            for d in docs.iter().filter(|d| d.get("detection").is_some()) {
                let hit = s_of(d, "name").as_deref() == Some(r.as_str())
                    || s_of(d, "id")
                        .map(|i| i.eq_ignore_ascii_case(r))
                        .unwrap_or(false);
                if !hit {
                    continue;
                }
                match sigma::load_rule_text(&to_yaml(d), map) {
                    Ok(rule) => {
                        let mut notes = BTreeSet::new();
                        match sigma::convert(&rule, target, &mut notes) {
                            Ok(q) => out.push(BaseQuery::Query {
                                rule: r.clone(),
                                file: f.clone(),
                                query: q,
                            }),
                            Err(e) => out.push(BaseQuery::CannotConvert {
                                rule: r.clone(),
                                error: e,
                            }),
                        }
                    }
                    Err(e) => out.push(BaseQuery::CannotLoad {
                        rule: r.clone(),
                        error: e,
                    }),
                }
            }
        }
    }
    Some(out)
}

/// Text output of correlation rows from `--events` and `backtest` (rows from
/// `Set::rows` or `Set::events_rows`).
pub(crate) fn print_rows(rows: &[Value]) {
    for r in rows {
        let path = r["path"].as_str().unwrap_or("");
        let title = r["title"].as_str().unwrap_or("");
        println!("\ncorrelation {}  {}", path, title);
        if let Some(e) = r["error"].as_str() {
            println!("  error: {}", e);
            continue;
        }
        if let Some(n) = r["note"].as_str() {
            println!("  {}", n);
            continue;
        }
        println!(
            "  {} fired {} time(s) over {} matching event(s)",
            r["type"].as_str().unwrap_or(""),
            r["firings"],
            r["events_matched"]
        );
        if let Some(f) = r["first"].as_object() {
            let g: Vec<String> = f["group"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| format!("{}={}", k, v.as_str().unwrap_or("")))
                        .collect()
                })
                .unwrap_or_default();
            println!(
                "  first: group [{}] count {} from {} to {}",
                g.join(", "),
                f["count"],
                f["start"].as_str().unwrap_or(""),
                f["end"].as_str().unwrap_or("")
            );
        }
        for (k, what) in [
            ("skipped_no_time", "without a time"),
            ("skipped_no_group_field", "without a group-by field"),
        ] {
            if r[k].as_u64().unwrap_or(0) > 0 {
                println!("  {} matching event(s) skipped: {}", r[k], what);
            }
        }
    }
}

/// Rows saying correlations are not backtested on a search source.
pub(crate) fn not_backtested_rows(set: &Set, kind: &str) -> Vec<Value> {
    set.corrs
        .iter()
        .map(|c| {
            let mut row = c.row_base();
            row["note"] = json!(format!(
                "not backtested on this {} data source (a correlation needs every event in order; use a files source, or build the threshold in the SIEM); its base rules are backtested",
                kind
            ));
            row
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn y(text: &str) -> Value {
        sigma::parse_yaml(text).unwrap().remove(0)
    }

    fn corr(kind: Kind, rules: usize, cmp: Cmp, n: u64, span_s: u64) -> Correlation {
        Correlation {
            kind,
            rules: (0..rules).map(|i| format!("r{}", i)).collect(),
            group_by: vec!["ip".into()],
            timespan_ms: span_s * 1000,
            timespan: format!("{}s", span_s),
            cmp,
            n,
            field: None,
        }
    }

    fn ob(t: u64, g: &str, m: &[usize], v: Option<&str>) -> Obs {
        Obs {
            ts: t * 1000,
            group: vec![g.into()],
            matched: m.to_vec(),
            value: v.map(String::from),
        }
    }

    #[test]
    fn timespans() {
        assert_eq!(parse_timespan("30s"), Ok(30_000));
        assert_eq!(parse_timespan("5m"), Ok(300_000));
        assert_eq!(parse_timespan("1h"), Ok(3_600_000));
        assert_eq!(parse_timespan("1d"), Ok(86_400_000));
        assert!(parse_timespan("5").unwrap_err().contains("unit"));
        assert!(parse_timespan("m").is_err());
        assert!(parse_timespan("0m").is_err());
        assert!(parse_timespan("1M").unwrap_err().contains("months"));
        assert!(parse_timespan("5 minutes").is_err());
    }

    const GOOD: &str = "title: t
correlation:
  type: event_count
  rules: [a]
  group-by: [ip]
  timespan: 5m
  condition:
    gte: 5
";

    #[test]
    fn parses_a_good_correlation() {
        let p = parse(&y(GOOD));
        assert!(p.errors.is_empty(), "{:?}", p.errors);
        let c = p.corr.unwrap();
        assert_eq!(c.kind, Kind::EventCount);
        assert_eq!((c.cmp, c.n, c.timespan_ms), (Cmp::Gte, 5, 300_000));
        let p = parse(&y(
            "title: t\ncorrelation:\n  type: value_count\n  rules: [a]\n  timespan: 10m\n  condition:\n    gte: 4\n    field: user\n",
        ));
        assert_eq!(p.corr.unwrap().field.as_deref(), Some("user"));
    }

    #[test]
    fn rejects_bad_correlations() {
        let bad = |s: &str, want: &str| {
            let p = parse(&y(s));
            assert!(
                p.errors.iter().any(|e| e.contains(want)),
                "{:?} for {}",
                p.errors,
                want
            );
            assert!(p.corr.is_none());
        };
        bad(&GOOD.replace("event_count", "magic"), "not one of");
        bad(&GOOD.replace("  type: event_count\n", ""), "no type");
        bad(&GOOD.replace("  rules: [a]\n", ""), "no rules");
        bad(&GOOD.replace("rules: [a]", "rules: a"), "non-empty list");
        bad(&GOOD.replace("[ip]", "ip"), "group-by must be a list");
        bad(&GOOD.replace("5m", "5"), "unit");
        bad(&GOOD.replace("  timespan: 5m\n", ""), "no timespan");
        bad(&GOOD.replace("gte: 5", "gte: many"), "whole number");
        bad(&GOOD.replace("gte: 5", "approx: 5"), "not one of gte");
        bad(&GOOD.replace("gte: 5", "gte: 5\n    lt: 9"), "only one");
        bad(
            &GOOD.replace("  condition:\n    gte: 5\n", ""),
            "no condition",
        );
        bad(
            &GOOD.replace("gte: 5", "gte: 5\n    field: x"),
            "only for value_count",
        );
        bad(
            &GOOD.replace("event_count", "value_count"),
            "needs `field:`",
        );
        bad(
            &GOOD.replace("event_count", "temporal"),
            "at least two rules",
        );
        bad(&GOOD.replace("[a]", "[a, A]"), "listed twice");
    }

    #[test]
    fn flags_unsupported_and_warns() {
        let p = parse(&y(&format!("{}  aliases:\n    x: {{}}\n", GOOD)));
        assert!(p.corr.is_none());
        assert!(p.unsupported[0].contains("aliases"));
        let p = parse(&y(&GOOD.replace("gte: 5", "lte: 5")));
        assert!(p.corr.is_some());
        assert!(p.warnings.iter().any(|w| w.contains("lte, lt and eq")));
        let p = parse(&y(&format!("{}  colour: red\n", GOOD)));
        assert!(p.warnings.iter().any(|w| w.contains("colour")));
        let p = parse(&y(
            "title: t\ncorrelation:\n  type: temporal\n  rules: [a, b]\n  timespan: 1m\n  condition:\n    gte: 2\n",
        ));
        assert!(p.corr.is_some());
        assert!(p.warnings.iter().any(|w| w.contains("temporal")));
    }

    #[test]
    fn event_count_fires_once_per_burst() {
        let c = corr(Kind::EventCount, 1, Cmp::Gte, 5, 300);
        // Ten events a minute apart from one address: one continuous burst.
        let obs: Vec<Obs> = (0..10).map(|i| ob(i * 60, "1.1.1.1", &[0], None)).collect();
        let f = evaluate(&c, &obs);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].count, 5);
        assert_eq!((f[0].start, f[0].end), (0, 540_000));
        // Four in five minutes is not enough.
        let obs: Vec<Obs> = (0..4).map(|i| ob(i * 60, "1.1.1.1", &[0], None)).collect();
        assert!(evaluate(&c, &obs).is_empty());
        // Two bursts far apart are two firings.
        let mut obs: Vec<Obs> = (0..5).map(|i| ob(i, "1.1.1.1", &[0], None)).collect();
        obs.extend((0..5).map(|i| ob(10_000 + i, "1.1.1.1", &[0], None)));
        assert_eq!(evaluate(&c, &obs).len(), 2);
    }

    #[test]
    fn window_edges_are_half_open_and_input_order_is_free() {
        let c = corr(Kind::EventCount, 1, Cmp::Gte, 3, 10);
        // 0, 5, 10: the last is exactly the timespan after the first: outside.
        let obs = vec![
            ob(10, "g", &[0], None),
            ob(0, "g", &[0], None),
            ob(5, "g", &[0], None),
        ];
        assert!(evaluate(&c, &obs).is_empty());
        let obs = vec![
            ob(9, "g", &[0], None),
            ob(0, "g", &[0], None),
            ob(5, "g", &[0], None),
        ];
        assert_eq!(evaluate(&c, &obs).len(), 1);
    }

    #[test]
    fn groups_are_separate() {
        let c = corr(Kind::EventCount, 1, Cmp::Gte, 3, 60);
        let obs = vec![
            ob(0, "a", &[0], None),
            ob(1, "b", &[0], None),
            ob(2, "a", &[0], None),
            ob(3, "b", &[0], None),
            ob(4, "a", &[0], None),
        ];
        let f = evaluate(&c, &obs);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].group, vec!["a".to_string()]);
    }

    #[test]
    fn other_comparisons() {
        let obs: Vec<Obs> = (0..3).map(|i| ob(i, "g", &[0], None)).collect();
        assert!(evaluate(&corr(Kind::EventCount, 1, Cmp::Gt, 3, 60), &obs).is_empty());
        assert_eq!(
            evaluate(&corr(Kind::EventCount, 1, Cmp::Gt, 2, 60), &obs).len(),
            1
        );
        assert_eq!(
            evaluate(&corr(Kind::EventCount, 1, Cmp::Eq, 3, 60), &obs).len(),
            1
        );
        assert_eq!(
            evaluate(&corr(Kind::EventCount, 1, Cmp::Lte, 3, 60), &obs).len(),
            1
        );
        assert!(evaluate(&corr(Kind::EventCount, 1, Cmp::Lt, 1, 60), &obs).is_empty());
    }

    #[test]
    fn value_count_counts_distinct_values() {
        let c = corr(Kind::ValueCount, 1, Cmp::Gte, 4, 600);
        let mk = |users: &[&str]| -> Vec<Obs> {
            users
                .iter()
                .enumerate()
                .map(|(i, u)| ob(i as u64 * 10, "9.9.9.9", &[0], Some(u)))
                .collect()
        };
        // Many attempts but only three names.
        assert!(evaluate(&c, &mk(&["a", "b", "c", "a", "b", "c", "a"])).is_empty());
        let f = evaluate(&c, &mk(&["a", "b", "a", "c", "d"]));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].count, 4);
        // A name that leaves the window stops counting.
        let obs = vec![
            ob(0, "g", &[0], Some("a")),
            ob(100, "g", &[0], Some("b")),
            ob(200, "g", &[0], Some("c")),
            ob(700, "g", &[0], Some("d")),
        ];
        assert!(evaluate(&c, &obs).is_empty());
    }

    #[test]
    fn temporal_needs_every_rule_in_the_window() {
        let c = corr(Kind::Temporal, 2, Cmp::Gte, 1, 60);
        // Either order.
        let f = evaluate(&c, &[ob(0, "g", &[1], None), ob(30, "g", &[0], None)]);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].start, f[0].end, f[0].count), (0, 30_000, 2));
        // Too far apart.
        assert!(evaluate(&c, &[ob(0, "g", &[0], None), ob(60, "g", &[1], None)]).is_empty());
        // The same rule twice is not both rules.
        assert!(evaluate(&c, &[ob(0, "g", &[0], None), ob(1, "g", &[0], None)]).is_empty());
        // One event matching both rules counts for both.
        assert_eq!(evaluate(&c, &[ob(0, "g", &[0, 1], None)]).len(), 1);
        // Different groups do not combine.
        assert!(evaluate(&c, &[ob(0, "a", &[0], None), ob(1, "b", &[1], None)]).is_empty());
    }

    #[test]
    fn temporal_ordered_needs_the_listed_order() {
        let c = corr(Kind::TemporalOrdered, 3, Cmp::Gte, 1, 100);
        let ok = [
            ob(0, "g", &[0], None),
            ob(10, "g", &[1], None),
            ob(20, "g", &[2], None),
        ];
        assert_eq!(evaluate(&c, &ok).len(), 1);
        let wrong = [
            ob(0, "g", &[1], None),
            ob(10, "g", &[0], None),
            ob(20, "g", &[2], None),
        ];
        assert!(evaluate(&c, &wrong).is_empty());
        // A later start can still finish in time.
        let late = [
            ob(0, "g", &[0], None),
            ob(150, "g", &[0], None),
            ob(160, "g", &[1], None),
            ob(170, "g", &[2], None),
        ];
        let f = evaluate(&c, &late);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].start, 150_000);
        // Same-time events keep their input order.
        let same = [
            ob(5, "g", &[0], None),
            ob(5, "g", &[1], None),
            ob(5, "g", &[2], None),
        ];
        assert_eq!(evaluate(&c, &same).len(), 1);
        // One event cannot be two steps.
        let one = [ob(0, "g", &[0, 1, 2], None)];
        assert!(evaluate(&c, &one).is_empty());
    }

    #[test]
    fn event_times() {
        let t = |v: Value| event_time(&v);
        assert_eq!(
            t(json!({"@timestamp": "2026-01-01T00:00:00Z"})),
            Some(1_767_225_600_000)
        );
        assert_eq!(t(json!({"ts": 1_767_225_600})), Some(1_767_225_600_000));
        assert_eq!(
            t(json!({"time": 1_767_225_600_000u64})),
            Some(1_767_225_600_000)
        );
        assert_eq!(t(json!({"_time": "1767225600"})), Some(1_767_225_600_000));
        assert_eq!(t(json!({"event": {"time": "2026-01-01 00:00:00"}})), None);
        // The first field that holds a time wins; a bad one is passed over.
        assert_eq!(t(json!({"@timestamp": "soon", "ts": 5})), Some(5000));
        assert_eq!(t(json!({"msg": "x"})), None);
    }

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("indra-corr-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const BASE: &str = "title: failed ssh
id: 0b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d
name: ssh_fail
logsource:
  product: linux
detection:
  sel:
    msg|contains: Failed password
  condition: sel
";

    #[test]
    fn set_fixtures_and_events_end_to_end() {
        let d = temp("e2e");
        std::fs::write(d.join("base.yml"), BASE).unwrap();
        std::fs::write(
            d.join("burst.yml"),
            "title: burst\nid: 1b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d\ncorrelation:\n  type: event_count\n  rules: [ssh_fail]\n  group-by: [src]\n  timespan: 1m\n  condition:\n    gte: 3\n",
        )
        .unwrap();
        let line = |t: u32, src: &str| {
            format!(
                "{{\"@timestamp\":\"2026-01-01T00:00:{:02}Z\",\"msg\":\"Failed password for x\",\"src\":\"{}\"}}\n",
                t, src
            )
        };
        std::fs::write(
            d.join("burst.match.jsonl"),
            format!("{}{}{}", line(1, "a"), line(2, "a"), line(3, "a")),
        )
        .unwrap();
        std::fs::write(
            d.join("burst.nomatch.jsonl"),
            format!("{}{}{}", line(1, "a"), line(2, "b"), line(3, "a")),
        )
        .unwrap();
        let files = vec![d.join("base.yml"), d.join("burst.yml")];
        let set = Set::load(&files, &FieldMap::new());
        assert!(!set.has_correlation(&files[0]));
        assert!(set.has_correlation(&files[1]));
        assert!(set.lint().is_empty(), "{:?}", set.lint());
        let rows = set.fixture_rows(&files[1]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["status"], "pass", "{}", rows[0]);
        // Break the match fixture: two events only.
        std::fs::write(
            d.join("burst.match.jsonl"),
            format!("{}{}", line(1, "a"), line(2, "a")),
        )
        .unwrap();
        let rows = set.fixture_rows(&files[1]);
        assert_eq!(rows[0]["status"], "fail");
        // An event without a time is a failure.
        std::fs::write(
            d.join("burst.match.jsonl"),
            "{\"msg\":\"Failed password\",\"src\":\"a\"}\n",
        )
        .unwrap();
        let rows = set.fixture_rows(&files[1]);
        assert!(rows[0]["failures"][0].as_str().unwrap().contains("no time"));
        // --events
        let events: Vec<Value> = [line(1, "a"), line(2, "a"), line(3, "a"), line(4, "a")]
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let rows = set.events_rows(&events);
        assert_eq!(rows[0]["firings"], 1);
        assert_eq!(rows[0]["first"]["group"]["src"], "a");
        assert_eq!(rows[0]["first"]["count"], 4);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unknown_and_nested_references_are_reported() {
        let d = temp("refs");
        std::fs::write(d.join("base.yml"), BASE).unwrap();
        std::fs::write(
            d.join("c.yml"),
            "title: c\nname: outer\ncorrelation:\n  type: event_count\n  rules: [missing]\n  timespan: 1m\n  condition:\n    gte: 2\n---\ntitle: d\ncorrelation:\n  type: event_count\n  rules: [outer]\n  timespan: 1m\n  condition:\n    gte: 2\n",
        )
        .unwrap();
        let files = vec![d.join("base.yml"), d.join("c.yml")];
        let set = Set::load(&files, &FieldMap::new());
        let l = set.lint();
        assert!(l
            .iter()
            .any(|(_, e, m)| *e && m.contains("`missing` is not among")));
        assert!(l
            .iter()
            .any(|(_, e, m)| !*e && m.contains("nested correlations")));
        let rows = set.fixture_rows(&files[1]);
        assert!(rows.iter().all(|r| r["status"] == "error"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn multi_document_files_and_coverage_docs() {
        let d = temp("multi");
        let text = format!(
            "{}---\ntitle: burst\ntags:\n  - attack.t1110\ncorrelation:\n  type: event_count\n  rules: [ssh_fail]\n  timespan: 1m\n  condition:\n    gte: 2\n",
            BASE
        );
        let f = d.join("both.yml");
        std::fs::write(&f, &text).unwrap();
        let set = Set::load(std::slice::from_ref(&f), &FieldMap::new());
        assert!(set.lint().is_empty(), "{:?}", set.lint());
        let extra = extra_docs(std::slice::from_ref(&f));
        assert_eq!(extra.len(), 1);
        assert_eq!(extra[0].1["title"], "burst");
        let multi = lint_multi(&f, &text, |t| {
            vec![(false, format!("seen {}", t.is_empty()))]
        })
        .unwrap();
        assert!(multi.iter().any(|(_, m)| m.starts_with("failed ssh: ")));
        assert!(multi.iter().any(|(_, m)| m.starts_with("no fixtures")));
        // A plain multi-document file without a correlation is left alone.
        assert!(lint_multi(&f, &format!("{}---\n{}", BASE, BASE), |_| vec![]).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}
