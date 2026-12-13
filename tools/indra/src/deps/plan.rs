//! The upgrade plan: for each vulnerable package (in each manifest), the
//! smallest version that clears every advisory listed for it.
//!
//! Per advisory the smallest fixed version above the installed one is taken
//! (a fixed version below it belongs to another release line and clears
//! nothing here); the plan's version is the highest of those. Versions that
//! cannot be compared are reported as uncertain, never guessed.

use super::ver::{self, Ver};
use super::{severity_rank, AuditResult, Vulnerability};
use serde::Serialize;
use std::collections::BTreeMap;

/// One row of the plan: one package version in one manifest.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Upgrade {
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub manifest: String,
    pub direct: Option<bool>,
    pub dev: Option<bool>,
    /// The smallest version that clears every advisory in `clears`; `None`
    /// when no advisory has a usable fixed version above the installed one.
    pub to: Option<String>,
    /// `patch`, `minor` or `major` (see `ver::bump`); `None` without `to`.
    pub step: Option<String>,
    /// Every advisory listed for this package version.
    pub advisories: Vec<String>,
    /// Highest severity among all of them.
    pub severity: String,
    /// The advisories `to` clears.
    pub clears: Vec<String>,
    /// Highest severity among those `to` clears.
    pub clears_severity: Option<String>,
    /// Advisories with no fixed version above the installed one.
    pub no_fix: Vec<String>,
    /// Advisories whose match or fixed versions could not be compared.
    pub uncertain: Vec<String>,
    /// The installed version itself has a shape that cannot be compared.
    pub version_uncertain: bool,
}

fn direct_rank(d: Option<bool>) -> u8 {
    match d {
        Some(true) => 0,
        None => 1,
        Some(false) => 2,
    }
}

fn worst<'a>(a: Option<&'a str>, b: &'a str) -> Option<&'a str> {
    match a {
        Some(x) if severity_rank(x) >= severity_rank(b) => Some(x),
        _ => Some(b),
    }
}

fn row(group: &[&Vulnerability]) -> Upgrade {
    let first = group[0];
    let current = ver::parse(&first.version);
    let mut advisories = Vec::new();
    let mut severity: Option<&str> = None;
    let mut fixes: Vec<(String, &str, Ver, String)> = Vec::new();
    let mut no_fix = Vec::new();
    let mut uncertain = Vec::new();
    for v in group {
        if advisories.contains(&v.id) {
            continue;
        }
        advisories.push(v.id.clone());
        severity = worst(severity, &v.severity);
        if v.match_kind == "uncertain" {
            uncertain.push(v.id.clone());
            continue;
        }
        if v.fixed.is_empty() {
            no_fix.push(v.id.clone());
            continue;
        }
        let Some(cur) = &current else {
            uncertain.push(v.id.clone());
            continue;
        };
        let parsed: Option<Vec<(Ver, &String)>> = v
            .fixed
            .iter()
            .map(|f| ver::parse(f).map(|p| (p, f)))
            .collect();
        let Some(parsed) = parsed else {
            uncertain.push(v.id.clone());
            continue;
        };
        match parsed
            .into_iter()
            .filter(|(p, _)| p > cur)
            .min_by(|a, b| a.0.cmp(&b.0))
        {
            Some((p, s)) => fixes.push((v.id.clone(), v.severity.as_str(), p, s.clone())),
            // Only fixed on another, older release line.
            None => no_fix.push(v.id.clone()),
        }
    }
    let to = fixes
        .iter()
        .max_by(|a, b| a.2.cmp(&b.2))
        .map(|f| f.3.clone());
    let mut clears_severity: Option<&str> = None;
    for f in &fixes {
        clears_severity = worst(clears_severity, f.1);
    }
    Upgrade {
        ecosystem: first.ecosystem.clone(),
        package: first.package.clone(),
        version: first.version.clone(),
        manifest: first.manifest.clone(),
        direct: first.direct,
        dev: first.dev,
        step: to
            .as_deref()
            .and_then(|t| ver::bump(&first.version, t))
            .map(str::to_string),
        to,
        advisories,
        severity: severity.unwrap_or("unknown").to_string(),
        clears: fixes.into_iter().map(|f| f.0).collect(),
        clears_severity: clears_severity.map(str::to_string),
        no_fix,
        uncertain,
        version_uncertain: current.is_none(),
    }
}

/// The upgrade plan for an audit: one row per vulnerable package version and
/// manifest, direct ones first, then by highest severity.
pub fn upgrade_plan(r: &AuditResult) -> Vec<Upgrade> {
    let mut groups: BTreeMap<(&str, &str, &str, &str), Vec<&Vulnerability>> = BTreeMap::new();
    for v in &r.vulnerabilities {
        groups
            .entry((
                v.ecosystem.as_str(),
                v.package.as_str(),
                v.version.as_str(),
                v.manifest.as_str(),
            ))
            .or_default()
            .push(v);
    }
    let mut rows: Vec<Upgrade> = groups.values().map(|g| row(g)).collect();
    rows.sort_by(|a, b| {
        direct_rank(a.direct)
            .cmp(&direct_rank(b.direct))
            .then(severity_rank(&b.severity).cmp(&severity_rank(&a.severity)))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.manifest.cmp(&b.manifest))
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(id: &str, pkg: &str, version: &str, fixed: &[&str], sev: &str) -> Vulnerability {
        Vulnerability {
            id: id.into(),
            aliases: vec![],
            summary: String::new(),
            details: String::new(),
            symbols: vec![],
            severity: sev.into(),
            cvss: None,
            package: pkg.into(),
            ecosystem: "PyPI".into(),
            version: version.into(),
            fixed: fixed.iter().map(|s| s.to_string()).collect(),
            manifest: "requirements.txt".into(),
            direct: Some(true),
            dev: Some(false),
            url: String::new(),
            match_kind: "range".into(),
        }
    }

    fn plan(vs: Vec<Vulnerability>) -> Vec<Upgrade> {
        upgrade_plan(&AuditResult {
            source: "advisories".into(),
            packages: 0,
            checked: 0,
            unpinned: 0,
            vulnerable_packages: 0,
            counts: BTreeMap::new(),
            vulnerabilities: vs,
            notes: vec![],
        })
    }

    #[test]
    fn the_highest_of_the_smallest_fixes_clears_them_all() {
        let p = plan(vec![
            v("A", "jinja2", "2.10", &["2.10.1"], "high"),
            v("B", "jinja2", "2.10", &["2.11.3"], "medium"),
            v("C", "jinja2", "2.10", &["2.10.3", "3.0.0"], "low"),
        ]);
        assert_eq!(p.len(), 1);
        let r = &p[0];
        assert_eq!(r.to.as_deref(), Some("2.11.3"));
        assert_eq!(r.step.as_deref(), Some("minor"));
        assert_eq!(r.clears, vec!["A", "B", "C"]);
        assert_eq!(r.clears_severity.as_deref(), Some("high"));
        assert_eq!(r.severity, "high");
        assert!(r.no_fix.is_empty() && r.uncertain.is_empty() && !r.version_uncertain);
    }

    #[test]
    fn a_fix_on_an_older_line_clears_nothing() {
        let p = plan(vec![
            // fixed on the 1.x line (below) and on the 2.x line (above)
            v("A", "pyyaml", "2.5.0", &["1.2.9", "2.6.1"], "critical"),
            // fixed only on the 1.x line: nothing above 2.5.0
            v("B", "pyyaml", "2.5.0", &["1.2.9"], "high"),
        ]);
        let r = &p[0];
        assert_eq!(r.to.as_deref(), Some("2.6.1"));
        assert_eq!(r.step.as_deref(), Some("minor"));
        assert_eq!(r.clears, vec!["A"]);
        assert_eq!(r.no_fix, vec!["B"]);
        assert_eq!(r.advisories, vec!["A", "B"]);
    }

    #[test]
    fn no_fix_at_all() {
        let p = plan(vec![v("A", "x", "1.0.0", &[], "high")]);
        let r = &p[0];
        assert_eq!((r.to.clone(), r.step.clone()), (None, None));
        assert_eq!(r.no_fix, vec!["A"]);
        assert!(r.clears.is_empty() && r.clears_severity.is_none());
        assert_eq!(r.severity, "high");
    }

    #[test]
    fn versions_that_cannot_be_compared_are_uncertain() {
        // the installed version has an unknown shape
        let p = plan(vec![v("A", "x", "1.0~beta", &["1.0.1"], "high")]);
        assert!(p[0].version_uncertain);
        assert_eq!(p[0].uncertain, vec!["A"]);
        assert_eq!(p[0].to, None);
        // a fixed version with an unknown shape: not guessed, even beside a good one
        let p = plan(vec![
            v("A", "x", "1.0.0", &["1.0.0-foo", "1.2.0"], "high"),
            v("B", "x", "1.0.0", &["1.1.0"], "low"),
        ]);
        assert_eq!(p[0].uncertain, vec!["A"]);
        assert_eq!(p[0].to.as_deref(), Some("1.1.0"));
        assert_eq!(p[0].clears, vec!["B"]);
        assert_eq!(p[0].clears_severity.as_deref(), Some("low"));
        assert_eq!(p[0].severity, "high");
        // the match itself could not be decided
        let mut u = v("C", "x", "1.0.0", &[], "medium");
        u.match_kind = "uncertain".into();
        let p = plan(vec![u]);
        assert_eq!(p[0].uncertain, vec!["C"]);
        assert!(p[0].no_fix.is_empty());
    }

    #[test]
    fn steps_follow_the_version_numbers() {
        let p = plan(vec![v("A", "x", "0.4.1", &["0.5.0"], "low")]);
        assert_eq!(p[0].step.as_deref(), Some("major"));
        let p = plan(vec![v("A", "x", "1.4.1", &["2.0.0"], "low")]);
        assert_eq!(p[0].step.as_deref(), Some("major"));
    }

    #[test]
    fn rows_per_manifest_direct_first_then_severity() {
        let mut t = v("T", "lodash", "4.17.11", &["4.17.21"], "critical");
        t.direct = Some(false);
        t.ecosystem = "npm".into();
        t.manifest = "package-lock.json".into();
        let mut unknown = v("U", "requests", "2.19.0", &["2.20.0"], "medium");
        unknown.direct = None;
        let mut other = v("A", "jinja2", "2.10", &["2.10.1"], "high");
        other.manifest = "sub/requirements.txt".into();
        let p = plan(vec![
            t,
            unknown,
            v("L", "flask", "1.0", &["1.0.1"], "low"),
            v("A", "jinja2", "2.10", &["2.10.1"], "high"),
            other,
        ]);
        let order: Vec<(&str, &str)> = p
            .iter()
            .map(|r| (r.package.as_str(), r.manifest.as_str()))
            .collect();
        assert_eq!(
            order,
            vec![
                ("jinja2", "requirements.txt"),
                ("jinja2", "sub/requirements.txt"),
                ("flask", "requirements.txt"),
                ("requests", "requirements.txt"),
                ("lodash", "package-lock.json"),
            ]
        );
        // the same advisory twice in one group counts once
        let p = plan(vec![
            v("A", "x", "1.0.0", &["1.0.1"], "low"),
            v("A", "x", "1.0.0", &["1.0.1"], "low"),
        ]);
        assert_eq!(p[0].advisories, vec!["A"]);
        assert!(plan(vec![]).is_empty());
    }
}
