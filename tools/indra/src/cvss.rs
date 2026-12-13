//! CVSS 3.0 and 3.1 base scores from a base vector (`indra review cvss`).
//!
//! The base formula is the same in both versions; they differ in how the
//! last step rounds up. 3.0 takes the smallest one-decimal number that is
//! not below the value (`ceil(x * 10) / 10`), which floating point noise can
//! push a tenth too high. 3.1 rounds to five decimals first, so a value
//! that is a whole tenth up to noise stays there. Only base metrics are
//! supported: temporal and environmental ones are refused.

/// The metrics a base vector must carry, in the order the specification lists them.
const BASE: [&str; 8] = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];

/// Temporal and environmental metric names (refused: only the base score is computed).
const OTHER: [&str; 15] = [
    "E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA", "CVSS",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    V30,
    V31,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Score {
    pub version: Version,
    pub score: f64,
}

/// The allowed values of a base metric.
fn allowed(metric: &str) -> &'static [&'static str] {
    match metric {
        "AV" => &["N", "A", "L", "P"],
        "AC" => &["L", "H"],
        "PR" => &["N", "L", "H"],
        "UI" => &["N", "R"],
        "S" => &["U", "C"],
        _ => &["H", "L", "N"],
    }
}

/// 3.1 Roundup, as the specification's appendix gives it (integer arithmetic).
pub fn roundup31(x: f64) -> f64 {
    let i = (x * 100_000.0).round() as i64;
    if i % 10_000 == 0 {
        i as f64 / 100_000.0
    } else {
        ((i / 10_000) + 1) as f64 / 10.0
    }
}

/// 3.0 Roundup: the smallest number with one decimal that is >= the input.
pub fn roundup30(x: f64) -> f64 {
    (x * 10.0).ceil() / 10.0
}

/// Parse and score a base vector such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
pub fn score(vector: &str) -> Result<Score, String> {
    let v = vector.trim();
    let mut parts = v.split('/');
    let version = match parts.next().unwrap_or("") {
        "CVSS:3.1" => Version::V31,
        "CVSS:3.0" => Version::V30,
        other => {
            return Err(format!(
                "wrong prefix {:?}: the vector must start with CVSS:3.1/ or CVSS:3.0/",
                other
            ))
        }
    };
    let mut got: Vec<(&str, &str)> = Vec::new();
    for p in parts {
        let Some((k, val)) = p.split_once(':') else {
            return Err(format!(
                "{:?} is not a metric: write each as NAME:VALUE, for example AV:N",
                p
            ));
        };
        if OTHER.contains(&k) {
            return Err(format!(
                "metric {} is a temporal or environmental metric: only base metrics are supported (AV, AC, PR, UI, S, C, I, A)",
                k
            ));
        }
        if !BASE.contains(&k) {
            return Err(format!(
                "unknown metric {:?}: the base metrics are AV, AC, PR, UI, S, C, I, A",
                k
            ));
        }
        if got.iter().any(|(g, _)| *g == k) {
            return Err(format!("metric {} appears more than once", k));
        }
        if !allowed(k).contains(&val) {
            return Err(format!(
                "invalid value {:?} for metric {}: use one of {}",
                val,
                k,
                allowed(k).join(", ")
            ));
        }
        got.push((k, val));
    }
    let missing: Vec<&str> = BASE
        .iter()
        .copied()
        .filter(|m| !got.iter().any(|(g, _)| g == m))
        .collect();
    if !missing.is_empty() {
        return Err(format!("missing base metric(s): {}", missing.join(", ")));
    }
    let m = |k: &str| {
        got.iter()
            .find(|(g, _)| *g == k)
            .map(|(_, v)| *v)
            .unwrap_or("")
    };
    let changed = m("S") == "C";
    let av = match m("AV") {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        _ => 0.2,
    };
    let ac = if m("AC") == "L" { 0.77 } else { 0.44 };
    let pr = match (m("PR"), changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        (_, false) => 0.27,
        (_, true) => 0.5,
    };
    let ui = if m("UI") == "N" { 0.85 } else { 0.62 };
    let cia = |k: &str| match m(k) {
        "H" => 0.56,
        "L" => 0.22,
        _ => 0.0,
    };
    let iss: f64 = 1.0 - (1.0 - cia("C")) * (1.0 - cia("I")) * (1.0 - cia("A"));
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let expl = 8.22 * av * ac * pr * ui;
    let up = |x: f64| match version {
        Version::V31 => roundup31(x),
        Version::V30 => roundup30(x),
    };
    let score = if impact <= 0.0 {
        0.0
    } else if changed {
        up((1.08 * (impact + expl)).min(10.0))
    } else {
        up((impact + expl).min(10.0))
    };
    Ok(Score { version, score })
}

/// The qualitative band of a score: none, low, medium, high or critical.
pub fn severity(score: f64) -> &'static str {
    if score <= 0.0 {
        "none"
    } else if score < 4.0 {
        "low"
    } else if score < 7.0 {
        "medium"
    } else if score < 9.0 {
        "high"
    } else {
        "critical"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Published base scores (NVD and the FIRST calculator).
    const KNOWN: &[(&str, f64)] = &[
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
        ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
        ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", 7.3),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
        ("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
        ("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N", 4.9),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3),
        ("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3),
        ("AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N", 3.8),
        ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
        ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.4),
        ("AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
        ("AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
        // Scope changed, each PR value.
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
        ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N", 7.7),
        ("AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N", 6.8),
        ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
        ("AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6),
        ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
        ("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
        // No impact.
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("AV:L/AC:H/PR:H/UI:R/S:C/C:N/I:N/A:N", 0.0),
    ];

    #[test]
    fn known_vectors_score_as_published_in_both_versions() {
        assert!(KNOWN.len() >= 25);
        for (v, want) in KNOWN {
            for pre in ["CVSS:3.1/", "CVSS:3.0/"] {
                let got = score(&format!("{pre}{v}")).unwrap();
                assert_eq!(got.score, *want, "{pre}{v}");
            }
        }
    }

    #[test]
    fn the_two_roundings_differ_on_noise() {
        // A whole tenth plus floating point noise: 3.0 goes up a tenth, 3.1 does not.
        assert_eq!(roundup30(4.000000000001), 4.1);
        assert_eq!(roundup31(4.000000000001), 4.0);
        assert_eq!(roundup31(4.02), 4.1);
        assert_eq!(roundup30(4.02), 4.1);
        assert_eq!(roundup31(0.0), 0.0);
        assert_eq!(roundup31(9.9), 9.9);
        assert_eq!(roundup31(4.0), 4.0);
        assert_eq!(roundup31(5.000011), 5.1);
    }

    #[test]
    fn bands() {
        assert_eq!(severity(0.0), "none");
        assert_eq!(severity(0.1), "low");
        assert_eq!(severity(3.9), "low");
        assert_eq!(severity(4.0), "medium");
        assert_eq!(severity(6.9), "medium");
        assert_eq!(severity(7.0), "high");
        assert_eq!(severity(8.9), "high");
        assert_eq!(severity(9.0), "critical");
        assert_eq!(severity(10.0), "critical");
    }

    #[test]
    fn bad_vectors_name_the_problem() {
        let e = |v: &str| score(v).unwrap_err();
        assert!(e("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").contains("wrong prefix"));
        assert!(e("CVSS:4.0/AV:N").contains("wrong prefix"));
        assert!(e("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H").contains("missing base metric(s): A"));
        assert!(e("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            .contains("AV appears more than once"));
        assert!(e("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1")
            .contains("unknown metric \"ZZ\""));
        assert!(e("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            .contains("invalid value \"X\" for metric AV"));
        assert!(e("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P")
            .contains("only base metrics are supported"));
        assert!(e("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L")
            .contains("only base metrics are supported"));
        assert!(e("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A").contains("not a metric"));
        assert!(e("").contains("wrong prefix"));
    }
}
