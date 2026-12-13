//! Version comparison for advisory ranges: dotted numbers with an optional
//! pre-release or post-release suffix. A pre-release sorts before the
//! release it belongs to. Anything this cannot place with confidence parses to
//! `None`, and the caller reports the match as uncertain instead of guessing.

use std::cmp::Ordering;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tok {
    Num(u64),
    /// (rank among the known words, the word itself)
    Word(u8, String),
}

#[derive(Clone, Debug)]
pub struct Ver {
    epoch: u64,
    nums: Vec<u64>,
    /// -1 pre-release, 0 release, 1 post-release.
    class: i8,
    pre: Vec<Tok>,
    post: u64,
}

impl PartialEq for Ver {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o) == Ordering::Equal
    }
}
impl Eq for Ver {}
impl PartialOrd for Ver {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Ver {
    fn cmp(&self, o: &Self) -> Ordering {
        self.epoch
            .cmp(&o.epoch)
            .then_with(|| {
                let n = self.nums.len().max(o.nums.len());
                for i in 0..n {
                    let a = self.nums.get(i).copied().unwrap_or(0);
                    let b = o.nums.get(i).copied().unwrap_or(0);
                    if a != b {
                        return a.cmp(&b);
                    }
                }
                Ordering::Equal
            })
            .then(self.class.cmp(&o.class))
            .then_with(|| self.pre.cmp(&o.pre))
            .then(self.post.cmp(&o.post))
    }
}

fn word_rank(w: &str) -> Option<u8> {
    Some(match w {
        "dev" => 0,
        "alpha" | "a" => 1,
        "beta" | "b" | "m" | "milestone" => 2,
        "c" | "rc" | "cr" | "pre" | "preview" => 3,
        "snapshot" => 4,
        _ => return None,
    })
}

/// Parse a version string; `None` when it has a shape this does not know.
pub fn parse(s: &str) -> Option<Ver> {
    let mut s = s.trim();
    s = s.strip_prefix('=').unwrap_or(s).trim();
    s = s.strip_prefix(['v', 'V']).unwrap_or(s);
    if let Some((a, _)) = s.split_once('+') {
        s = a;
    }
    let mut epoch = 0u64;
    if let Some((e, rest)) = s.split_once('!') {
        epoch = e.parse().ok()?;
        s = rest;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut nums = Vec::new();
    loop {
        let st = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if st == i {
            return None;
        }
        nums.push(s[st..i].parse::<u64>().ok()?);
        if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
            i += 1;
        } else {
            break;
        }
    }
    let rest = &s[i..];
    let mut v = Ver {
        epoch,
        nums,
        class: 0,
        pre: Vec::new(),
        post: 0,
    };
    if rest.is_empty() {
        return Some(v);
    }
    // Tokens of the suffix, remembering the separator before the first one.
    let first_sep = rest.chars().next().unwrap_or(' ');
    let mut toks: Vec<Tok> = Vec::new();
    let rb = rest.as_bytes();
    let mut j = 0;
    while j < rb.len() {
        let c = rb[j];
        if matches!(c, b'.' | b'-' | b'_') {
            j += 1;
        } else if c.is_ascii_digit() {
            let st = j;
            while j < rb.len() && rb[j].is_ascii_digit() {
                j += 1;
            }
            toks.push(Tok::Num(rest[st..j].parse().ok()?));
        } else if c.is_ascii_alphabetic() {
            let st = j;
            while j < rb.len() && rb[j].is_ascii_alphabetic() {
                j += 1;
            }
            let w = rest[st..j].to_ascii_lowercase();
            toks.push(Tok::Word(0, w));
        } else {
            return None;
        }
    }
    let first = toks.first()?.clone();
    match first {
        Tok::Word(_, w) => {
            if matches!(w.as_str(), "final" | "ga" | "release") {
                return Some(v);
            }
            if matches!(w.as_str(), "post" | "sp") {
                v.class = 1;
                if let Some(Tok::Num(n)) = toks.get(1) {
                    v.post = *n;
                }
                return Some(v);
            }
            word_rank(&w)?;
        }
        Tok::Num(n) => {
            // A numeric pre-release (Go pseudo-versions: v0.0.0-2019..., or
            // 1.2.4-0.2019...). Short numbers after a dash are ambiguous.
            let digits = n.to_string().len();
            if !(first_sep == '-' && (n == 0 || digits >= 8)) {
                return None;
            }
        }
    }
    v.class = -1;
    v.pre = toks
        .into_iter()
        .map(|t| match t {
            Tok::Word(_, w) => {
                let r = word_rank(&w).unwrap_or(5);
                Tok::Word(r, w)
            }
            n => n,
        })
        .collect();
    Some(v)
}

/// Compare two version strings; `None` when either cannot be placed.
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    Some(parse(a)?.cmp(&parse(b)?))
}

/// The kind of step from `from` up to `to`: `major` (a higher first number,
/// another epoch, or any change of the second number while the first is 0),
/// `minor` (a higher second number) or `patch` (anything smaller). `None` when
/// either cannot be placed.
pub fn bump(from: &str, to: &str) -> Option<&'static str> {
    let (a, b) = (parse(from)?, parse(to)?);
    let n = |v: &Ver, i: usize| v.nums.get(i).copied().unwrap_or(0);
    Some(if a.epoch != b.epoch || n(&a, 0) != n(&b, 0) {
        "major"
    } else if n(&a, 1) != n(&b, 1) {
        if n(&a, 0) == 0 {
            "major"
        } else {
            "minor"
        }
    } else {
        "patch"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lt(a: &str, b: &str) {
        assert_eq!(compare(a, b), Some(Ordering::Less), "{} < {}", a, b);
        assert_eq!(compare(b, a), Some(Ordering::Greater), "{} > {}", b, a);
    }

    #[test]
    fn numeric_parts_compare_as_numbers() {
        lt("2.4.1", "2.10.1");
        lt("1.9", "1.10.0");
        assert_eq!(compare("1.0", "1.0.0"), Some(Ordering::Equal));
        assert_eq!(compare("v1.2.3", "1.2.3"), Some(Ordering::Equal));
        assert_eq!(compare("0", "0.0.1"), Some(Ordering::Less));
    }

    #[test]
    fn pre_release_sorts_before_the_release() {
        lt("1.0.0-rc1", "1.0.0");
        lt("1.0.0rc1", "1.0.0");
        lt("1.0.0-alpha", "1.0.0-beta");
        lt("1.0.0-beta.2", "1.0.0-rc.1");
        lt("1.0.0.dev1", "1.0.0a1");
        lt("2.0.0-SNAPSHOT", "2.0.0");
        lt("1.0.0-rc1", "1.0.1");
    }

    #[test]
    fn post_releases_and_epochs() {
        lt("1.0.0", "1.0.0.post1");
        lt("1.0.0.post1", "1.0.1");
        lt("2.0", "1!1.0");
        assert_eq!(compare("1.0.0.Final", "1.0.0"), Some(Ordering::Equal));
    }

    #[test]
    fn go_pseudo_versions_are_pre_releases() {
        lt("v0.0.0-20190101120000-abcdef123456", "v0.0.1");
        lt(
            "v0.0.0-20190101120000-abcdef123456",
            "v0.0.0-20200101120000-abcdef123456",
        );
        assert_eq!(
            compare("v1.2.3+incompatible", "1.2.3"),
            Some(Ordering::Equal)
        );
    }

    #[test]
    fn bump_kinds() {
        assert_eq!(bump("1.4.2", "1.4.9"), Some("patch"));
        assert_eq!(bump("1.4.2", "1.6.0"), Some("minor"));
        assert_eq!(bump("1.4.2", "2.0.0"), Some("major"));
        assert_eq!(bump("0.4.1", "0.5.0"), Some("major"));
        assert_eq!(bump("0.4.1", "0.4.3"), Some("patch"));
        assert_eq!(bump("1.0", "1.0.1"), Some("patch"));
        assert_eq!(bump("1.0.0-rc1", "1.0.0"), Some("patch"));
        assert_eq!(bump("2.0", "1!1.0"), Some("major"));
        assert_eq!(bump("1.0~beta", "1.0.1"), None);
    }

    #[test]
    fn unknown_shapes_do_not_parse() {
        assert!(parse("").is_none());
        assert!(parse("latest").is_none());
        assert!(parse("1.2.3-foo").is_none());
        assert!(parse("1.2.3-1").is_none());
        assert!(parse("1.0~beta").is_none());
        assert_eq!(compare("1.0", "weird"), None);
    }
}
