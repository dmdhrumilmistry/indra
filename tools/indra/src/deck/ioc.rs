//! Indicators of compromise: extract them from any text, or sweep a data
//! source for them. Deterministic string work, no network of its own, and
//! read-only towards every SIEM: a sweep only calls `siem::search`.
//!
//! The extractor refangs first (`hxxp`, `[.]`, `[at]`, ...), then finds IPv4
//! and IPv6 addresses, URLs, domains, hashes (MD5, SHA-1, SHA-256, SHA-512),
//! e-mail addresses and CVE ids. It is built to give few false positives
//! on log and report text: version numbers are not IPs, file names are not
//! domains, and a hash must be a whole token of exactly the right length.

use crate::deck::siem::{self, Event, Query, Source};
use clap::{Args, Subcommand};
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

/// The most indicators one sweep searches for.
pub const MAX_SWEEP: usize = 200;
/// The most text one MCP call may pass in.
pub const MAX_TEXT: usize = 1_000_000;

// ---- the model --------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Ip,
    Url,
    Domain,
    Hash,
    Email,
    Cve,
}

impl Kind {
    pub const ALL: [Kind; 6] = [
        Kind::Ip,
        Kind::Url,
        Kind::Domain,
        Kind::Hash,
        Kind::Email,
        Kind::Cve,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Ip => "ip",
            Kind::Url => "url",
            Kind::Domain => "domain",
            Kind::Hash => "hash",
            Kind::Email => "email",
            Kind::Cve => "cve",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// `ip,domain,...` as kinds; empty means all.
pub fn parse_types(list: &[String]) -> Result<Vec<Kind>, String> {
    let mut out = Vec::new();
    for t in list.iter().flat_map(|s| s.split(',')) {
        let t = t.trim().to_lowercase();
        if t.is_empty() {
            continue;
        }
        let k = Kind::parse(&t).ok_or_else(|| {
            format!(
                "unknown indicator type '{}' (one of ip, domain, url, hash, email, cve)",
                t
            )
        })?;
        if !out.contains(&k) {
            out.push(k);
        }
    }
    if out.is_empty() {
        out = Kind::ALL.to_vec();
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Indicator {
    pub kind: Kind,
    pub value: String,
    pub count: u64,
    /// IP class (public, private, ...) or hash algorithm.
    pub note: String,
}

impl Indicator {
    pub fn to_json(&self, defanged: bool) -> Value {
        json!({ "type": self.kind.as_str(),
                "value": if defanged { defang(self.kind, &self.value) } else { self.value.clone() },
                "count": self.count, "note": self.note })
    }
}

// ---- refang and defang -------------------------------------------------------------------

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("a fixed pattern compiles"))
}

/// Undo the usual ways of making indicators harmless to click: `hxxp`,
/// `[.]`, `(.)`, `{.}`, `[dot]`, `[:]`, `[://]`, `[at]`, `[@]`.
pub fn refang(text: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(
        &R,
        r"(?i)\[://\]|\[:\]|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\[@\]|\[at\]|\bhxxps?",
    );
    r.replace_all(text, |c: &regex::Captures| {
        match c[0].to_lowercase().as_str() {
            "[://]" => "://".to_string(),
            "[:]" => ":".to_string(),
            "[.]" | "(.)" | "{.}" | "[dot]" => ".".to_string(),
            "[@]" | "[at]" => "@".to_string(),
            "hxxp" => "http".to_string(),
            "hxxps" => "https".to_string(),
            other => other.to_string(),
        }
    })
    .into_owned()
}

/// A value made safe to paste: `hxxp`, `[.]`.
pub fn defang(kind: Kind, value: &str) -> String {
    match kind {
        Kind::Ip | Kind::Domain => value.replace('.', "[.]"),
        Kind::Email => value.replace('.', "[.]").replace('@', "[@]"),
        Kind::Url => {
            let lower = value.to_lowercase();
            let v = if lower.starts_with("http") {
                format!("hxxp{}", &value[4..])
            } else if lower.starts_with("ftp") {
                format!("fxp{}", &value[3..])
            } else {
                value.to_string()
            };
            v.replace('.', "[.]")
        }
        Kind::Hash | Kind::Cve => value.to_string(),
    }
}

// ---- tables ------------------------------------------------------------------------------

/// Real top-level domains, common ones: the country codes and the generic
/// and new generic TLDs that turn up in logs and reports.
const TLDS: &str = "\
ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz \
ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu \
fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu \
id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly \
ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om \
pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz \
tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw \
com net org edu gov mil int info biz name pro mobi asia tel travel jobs museum coop aero cat xxx post arpa \
app dev page cloud online site website tech store shop club live link click work life world today space \
icu vip fun blog zone network systems solutions services digital agency email support center company group \
news media studio design software tools domains host hosting stream download win bid review party date trade \
cricket science faith racing accountant loan men gdn kim xyz top buzz monster rest bar cam city \
direct expert fit fund global guru help international ink works legal lol love ltd market \
money one ooo pics photo photos plus red run team tips tube vin wiki wtf zip mov cyou sbs cfd \
security exchange finance bank pay crypto bet casino poker game games porn sex adult dating \
academy engineering education school university training courses events tickets tours \
codes computer technology server bible church mom dad family kids baby \
africa amsterdam berlin london paris tokyo nyc moscow wien auction deals discount coupons cheap \
sale shopping fashion style health care clinic dental doctor hospital pharmacy audio video movie \
music radio film best business catering coffee cooking pizza restaurant";

/// Names that look like files: dropped as domains unless they are the
/// host of a URL (or of an e-mail address).
const FILE_LIKE: &[&str] = &[
    "exe", "dll", "sys", "js", "json", "yml", "yaml", "toml", "md", "txt", "log", "conf", "cfg",
    "py", "rs", "go", "sh", "ps1", "bat", "png", "jpg", "gif", "html", "htm", "css", "xml", "zip",
    "tar", "gz",
];

fn tlds() -> &'static HashSet<&'static str> {
    static T: OnceLock<HashSet<&'static str>> = OnceLock::new();
    T.get_or_init(|| TLDS.split_whitespace().collect())
}

// ---- classes of IP address ---------------------------------------------------------------

/// What an IPv4 address is: public, or why it is not.
pub fn class_v4(ip: Ipv4Addr) -> &'static str {
    let o = ip.octets();
    if o[0] == 0 {
        "reserved"
    } else if o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
    {
        "private"
    } else if o[0] == 127 {
        "loopback"
    } else if o[0] == 169 && o[1] == 254 {
        "link-local"
    } else if o[0] == 100 && (64..=127).contains(&o[1]) {
        "CGNAT"
    } else if (224..=239).contains(&o[0]) {
        "multicast"
    } else if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        "documentation"
    } else if o[0] >= 240
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
    {
        "reserved"
    } else {
        "public"
    }
}

/// What an IPv6 address is: public, or why it is not.
pub fn class_v6(ip: Ipv6Addr) -> &'static str {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return class_v4(v4);
    }
    let s = ip.segments();
    if ip.is_unspecified() {
        "reserved"
    } else if ip.is_loopback() {
        "loopback"
    } else if s[0] & 0xffc0 == 0xfe80 {
        "link-local"
    } else if s[0] & 0xfe00 == 0xfc00 {
        "private"
    } else if s[0] & 0xff00 == 0xff00 {
        "multicast"
    } else if s[0] == 0x2001 && s[1] == 0x0db8 {
        "documentation"
    } else if s[0] & 0xe000 == 0x2000 {
        "public"
    } else {
        "reserved"
    }
}

fn class_of(ip: &str) -> &'static str {
    if let Ok(v) = ip.parse::<Ipv4Addr>() {
        class_v4(v)
    } else if let Ok(v) = ip.parse::<Ipv6Addr>() {
        class_v6(v)
    } else {
        "public"
    }
}

// ---- extraction --------------------------------------------------------------------------

type Acc = HashMap<(Kind, String), (u64, String)>;

fn add(acc: &mut Acc, kind: Kind, value: String, note: &str) {
    let e = acc
        .entry((kind, value))
        .or_insert_with(|| (0, note.to_string()));
    e.0 += 1;
}

fn prev_char(t: &str, i: usize) -> Option<char> {
    t[..i].chars().next_back()
}

fn next_char(t: &str, i: usize) -> Option<char> {
    t[i..].chars().next()
}

fn word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Where the host sits in a URL: byte offsets into `url`.
fn url_host_range(url: &str) -> Option<(usize, usize)> {
    let a = url.find("://")? + 3;
    let rest = &url[a..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..auth_end];
    let ui = auth.rfind('@').map(|i| i + 1).unwrap_or(0);
    let hp = &auth[ui..];
    let off = a + ui;
    let (s, e) = if let Some(inner) = hp.strip_prefix('[') {
        (off + 1, off + 1 + inner.find(']')?)
    } else {
        let end = match hp.rfind(':') {
            Some(i) if hp[i + 1..].bytes().all(|b| b.is_ascii_digit()) => i,
            _ => hp.len(),
        };
        (off, off + end)
    };
    if s >= e {
        return None;
    }
    let host = &url[s..e];
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c))
    {
        return None;
    }
    Some((s, e))
}

fn octets_ok(s: &str) -> Option<Ipv4Addr> {
    let mut o = [0u8; 4];
    let mut n = 0;
    for p in s.split('.') {
        if n >= 4 || p.is_empty() || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        o[n] = p.parse::<u8>().ok()?;
        n += 1;
    }
    (n == 4).then(|| Ipv4Addr::from(o))
}

/// Not part of a longer dotted number or a name like v1.2.3.4.
fn v4_bounds_ok(t: &str, s: usize, e: usize) -> bool {
    if let Some(c) = prev_char(t, s) {
        if word(c) {
            return false;
        }
        if c == '.' && prev_char(t, s - 1).is_some_and(word) {
            return false;
        }
    }
    if let Some(c) = next_char(t, e) {
        if word(c) {
            return false;
        }
        if c == '.' && next_char(t, e + 1).is_some_and(word) {
            return false;
        }
    }
    true
}

/// Everything in `text`, refanged first, with counts. Sorted by type,
/// then count (most first), then value.
pub fn extract(text: &str) -> Vec<Indicator> {
    let t = refang(text);
    let mut acc: Acc = HashMap::new();
    // Byte ranges that are URL or e-mail hosts (a file-like name is a domain there).
    let mut hostish: Vec<(usize, usize)> = Vec::new();
    let mut url_spans: Vec<(usize, usize)> = Vec::new();

    // URLs.
    static URL: OnceLock<Regex> = OnceLock::new();
    for m in re(&URL, r#"(?i)\b(?:https?|ftp)://[^\s<>"'`]+"#).find_iter(&t) {
        let mut end = m.end();
        loop {
            let s = &t[m.start()..end];
            let cut = match s.chars().next_back() {
                Some(c) if ".,;:!?".contains(c) => true,
                Some(')') => s.matches('(').count() < s.matches(')').count(),
                Some(']') => s.matches('[').count() < s.matches(']').count(),
                Some('}') => s.matches('{').count() < s.matches('}').count(),
                _ => false,
            };
            if !cut {
                break;
            }
            end -= 1;
        }
        let url = &t[m.start()..end];
        let Some((hs, he)) = url_host_range(url) else {
            continue;
        };
        hostish.push((m.start() + hs, m.start() + he));
        url_spans.push((m.start(), end));
        add(&mut acc, Kind::Url, url.to_string(), "");
    }

    // E-mail addresses.
    static MAIL: OnceLock<Regex> = OnceLock::new();
    let mail = re(
        &MAIL,
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+",
    );
    for m in mail.find_iter(&t) {
        if url_spans
            .iter()
            .any(|&(s, e)| m.start() >= s && m.end() <= e)
        {
            continue;
        }
        let full = m.as_str();
        let at = full.find('@').unwrap_or(0);
        let local = full[..at].trim_start_matches(['.', '-', '+', '%']);
        let domain = &full[at + 1..];
        let tld = domain.rsplit('.').next().unwrap_or("").to_lowercase();
        if local.is_empty()
            || local.len() > 64
            || local.ends_with('.')
            || !tld.bytes().all(|b| b.is_ascii_alphabetic())
            || !tlds().contains(tld.as_str())
        {
            continue;
        }
        hostish.push((m.start() + at + 1, m.end()));
        add(
            &mut acc,
            Kind::Email,
            format!("{}@{}", local, domain).to_lowercase(),
            "",
        );
    }

    // IPv4.
    static V4: OnceLock<Regex> = OnceLock::new();
    for m in re(&V4, r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}").find_iter(&t) {
        if !v4_bounds_ok(&t, m.start(), m.end()) {
            continue;
        }
        if let Some(ip) = octets_ok(m.as_str()) {
            add(&mut acc, Kind::Ip, ip.to_string(), class_v4(ip));
        }
    }

    // IPv6.
    static V6: OnceLock<Regex> = OnceLock::new();
    for m in re(&V6, r"[0-9A-Fa-f:.]{3,}").find_iter(&t) {
        let mut s = m.start();
        let mut c = &t[s..m.end()];
        if c.starts_with(':') && !c.starts_with("::") {
            c = &c[1..];
            s += 1;
        }
        // Keep a trailing "::" (as in 2001:db8::).
        if !c.ends_with("::") {
            c = c.trim_end_matches([':', '.']);
        }
        let e = s + c.len();
        if c.matches(':').count() < 2 || !c.bytes().any(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if prev_char(&t, s).is_some_and(word) || next_char(&t, e).is_some_and(word) {
            continue;
        }
        if let Ok(ip) = c.parse::<Ipv6Addr>() {
            add(&mut acc, Kind::Ip, ip.to_string(), class_v6(ip));
        }
    }

    // Domains.
    static DOM: OnceLock<Regex> = OnceLock::new();
    let dom = re(
        &DOM,
        r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}",
    );
    for m in dom.find_iter(&t) {
        if prev_char(&t, m.start()).is_some_and(|c| word(c) || c == '-' || c == '.') {
            continue;
        }
        if next_char(&t, m.end()).is_some_and(|c| word(c) || c == '-' || c == '@') {
            continue;
        }
        let name = m.as_str().to_lowercase();
        let tld = name.rsplit('.').next().unwrap_or("");
        if name.len() > 253 || !tlds().contains(tld) {
            continue;
        }
        let is_host = hostish.iter().any(|&(s, e)| m.start() >= s && m.end() <= e);
        if FILE_LIKE.contains(&tld) && !is_host {
            continue;
        }
        add(&mut acc, Kind::Domain, name, "");
    }

    // Hashes: whole alphanumeric tokens only.
    static TOK: OnceLock<Regex> = OnceLock::new();
    for m in re(&TOK, r"[0-9A-Za-z]+").find_iter(&t) {
        let s = m.as_str();
        let algo = match s.len() {
            32 => "md5",
            40 => "sha1",
            64 => "sha256",
            128 => "sha512",
            _ => continue,
        };
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) || s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        add(&mut acc, Kind::Hash, s.to_lowercase(), algo);
    }

    // CVE ids.
    static CVE: OnceLock<Regex> = OnceLock::new();
    for m in re(&CVE, r"(?i)\bCVE-[0-9]{4}-[0-9]{4,7}\b").find_iter(&t) {
        add(&mut acc, Kind::Cve, m.as_str().to_uppercase(), "");
    }

    let mut out: Vec<Indicator> = acc
        .into_iter()
        .map(|((kind, value), (count, note))| Indicator {
            kind,
            value,
            count,
            note,
        })
        .collect();
    out.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(b.count.cmp(&a.count))
            .then(a.value.cmp(&b.value))
    });
    out
}

/// Keep only these kinds.
pub fn only_types(v: &mut Vec<Indicator>, kinds: &[Kind]) {
    v.retain(|i| kinds.contains(&i.kind));
}

/// Drop what is not public: private, loopback, link-local, CGNAT,
/// multicast, reserved and documentation addresses, and URLs whose host is
/// one (or is localhost).
pub fn public_only(v: &mut Vec<Indicator>) {
    v.retain(|i| match i.kind {
        Kind::Ip => i.note == "public",
        Kind::Url => match url_host_range(&i.value) {
            Some((s, e)) => {
                let h = &i.value[s..e];
                !h.eq_ignore_ascii_case("localhost") && class_of(h) == "public"
            }
            None => true,
        },
        _ => true,
    });
}

// ---- sweeping ----------------------------------------------------------------------------

/// What one indicator found in a source.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SweepHit {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub hits: usize,
    /// The search stopped at its limit: there may be more ("N or more").
    pub at_limit: bool,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    /// Up to five, the most frequent first.
    pub hosts: Vec<String>,
}

/// One indicator's result from the events its search returned.
pub fn hit_row(ind: &Indicator, events: &[Event], limit: usize) -> SweepHit {
    let times: Vec<u64> = events.iter().map(|e| e.ts).filter(|t| *t > 0).collect();
    let iso = |ms: u64| crate::mem::time::format_unix(ms / 1000);
    let mut hosts: BTreeMap<&str, usize> = BTreeMap::new();
    for e in events.iter().filter(|e| !e.host.is_empty()) {
        *hosts.entry(e.host.as_str()).or_default() += 1;
    }
    let mut hosts: Vec<(&str, usize)> = hosts.into_iter().collect();
    hosts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    SweepHit {
        kind: ind.kind.as_str().to_string(),
        value: ind.value.clone(),
        hits: events.len(),
        at_limit: events.len() >= limit,
        first_seen: times.iter().min().map(|t| iso(*t)),
        last_seen: times.iter().max().map(|t| iso(*t)),
        hosts: hosts.into_iter().take(5).map(|h| h.0.to_string()).collect(),
    }
}

/// Split into indicators with hits (most hits first, then by value) and
/// those without.
pub fn shape(rows: Vec<SweepHit>) -> (Vec<SweepHit>, Vec<SweepHit>) {
    let (mut hit, miss): (Vec<_>, Vec<_>) = rows.into_iter().partition(|r| r.hits > 0);
    hit.sort_by(|a, b| b.hits.cmp(&a.hits).then(a.value.cmp(&b.value)));
    (hit, miss)
}

/// The search text for an indicator: a quoted phrase.
pub fn phrase(kind: &str, value: &str) -> String {
    if matches!(kind, "wazuh" | "elastic" | "opensearch") {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        // Files and Splunk read quoted terms without escapes.
        format!("\"{}\"", value.replace('"', ""))
    }
}

#[derive(Debug, Serialize)]
pub struct SweepReport {
    pub source: String,
    pub from: u64,
    pub to: u64,
    pub limit_per: usize,
    pub searched: usize,
    pub left_out: usize,
    pub hits: Vec<SweepHit>,
    pub no_hits: Vec<SweepHit>,
}

/// The indicators to search for: from any text, deduplicated, at most
/// `MAX_SWEEP`; and the number left out.
pub fn prepare(text: &str, kinds: &[Kind]) -> (Vec<Indicator>, usize) {
    let mut v = extract(text);
    only_types(&mut v, kinds);
    let left = v.len().saturating_sub(MAX_SWEEP);
    v.truncate(MAX_SWEEP);
    (v, left)
}

/// Search `src` for every indicator in `text`, read-only, one search each.
pub async fn sweep_text(
    src: &Source,
    text: &str,
    kinds: &[Kind],
    from: u64,
    to: u64,
    limit_per: usize,
) -> Result<SweepReport, String> {
    let (inds, left_out) = prepare(text, kinds);
    if inds.is_empty() {
        return Err("no indicators found in the text".into());
    }
    let limit = limit_per.clamp(1, 2000);
    let mut rows = Vec::new();
    for ind in &inds {
        let q = Query {
            text: phrase(&src.cfg.kind, &ind.value),
            from,
            to,
            limit,
            min_level: None,
        };
        let events = siem::search(src, &q)
            .await
            .map_err(|e| format!("searching for {}: {}", ind.value, e))?;
        rows.push(hit_row(ind, &events, limit));
    }
    let (hits, no_hits) = shape(rows);
    Ok(SweepReport {
        source: src.cfg.name.clone(),
        from,
        to,
        limit_per: limit,
        searched: inds.len(),
        left_out,
        hits,
        no_hits,
    })
}

fn clipped(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "..."
    }
}

pub fn render_sweep(r: &SweepReport) -> String {
    use crate::deck::siem::one_line;
    let mut o = String::new();
    o.push_str(&format!(
        "Swept {} for {} indicator(s), {} to {} (UTC), at most {} events each.\n",
        one_line(&r.source),
        r.searched,
        crate::mem::time::format_unix(r.from),
        crate::mem::time::format_unix(r.to),
        r.limit_per
    ));
    if r.left_out > 0 {
        o.push_str(&format!(
            "{} more indicator(s) were left out: at most {} are searched.\n",
            r.left_out, MAX_SWEEP
        ));
    }
    if r.hits.is_empty() {
        o.push_str("\nNo indicator was found.\n");
    } else {
        o.push('\n');
        o.push_str(&format!(
            "{:>6}  {:<6} {:<48} {:<20} {:<20} {}\n",
            "HITS", "TYPE", "INDICATOR", "FIRST SEEN", "LAST SEEN", "HOSTS"
        ));
        for h in &r.hits {
            o.push_str(&format!(
                "{:>6}  {:<6} {:<48} {:<20} {:<20} {}\n",
                if h.at_limit {
                    format!("{}+", h.hits)
                } else {
                    h.hits.to_string()
                },
                h.kind,
                clipped(&one_line(&h.value), 48),
                h.first_seen.as_deref().unwrap_or("-"),
                h.last_seen.as_deref().unwrap_or("-"),
                one_line(&h.hosts.join(", "))
            ));
        }
        if r.hits.iter().any(|h| h.at_limit) {
            o.push_str(&format!(
                "(N+ means {} or more: the search stopped at its limit, so first and last seen are of the newest events.)\n",
                r.limit_per
            ));
        }
    }
    if !r.no_hits.is_empty() {
        let shown: Vec<String> = r
            .no_hits
            .iter()
            .take(20)
            .map(|h| clipped(&one_line(&h.value), 60))
            .collect();
        o.push_str(&format!(
            "\n{} indicator(s) with no hit: {}{}\n",
            r.no_hits.len(),
            shown.join(", "),
            if r.no_hits.len() > 20 {
                format!(" and {} more (--json lists all)", r.no_hits.len() - 20)
            } else {
                String::new()
            }
        ));
    }
    o
}

// ---- CLI ---------------------------------------------------------------------------------

/// `indra ioc`: extract indicators from text, or sweep a data source for them.
#[derive(Args)]
pub struct IocArgs {
    #[command(subcommand)]
    cmd: IocCmd,
}

#[derive(Subcommand)]
pub enum IocCmd {
    /// Pull IPs, URLs, domains, hashes, e-mail addresses and CVE ids out of any text
    #[command(
        after_help = "Defanged input (hxxp, [.], [at]) is refanged first. Reads FILE... or stdin. IP addresses are classed (public, private, loopback, link-local, CGNAT, multicast, reserved, documentation). --format stix prints a STIX 2.1 bundle: an indicator (pattern_type stix) per IP, domain, URL, hash and e-mail address, a vulnerability per CVE id; it holds every indicator found, so combine it with --types or --public-only to share only some."
    )]
    Extract(ExtractArgs),
    /// Search a data source (read-only) for indicators: how often, when, on which hosts
    #[command(
        after_help = "Indicators come from --iocs FILE or stdin, any text: they go through the same extractor. At most 200 are searched, one read-only search each, for the value as a quoted phrase. Data sources are [[tool]] entries in indra.toml (see `indra siem --help`)."
    )]
    Sweep(SweepArgs),
    /// Static analysis of saved e-mails (.eml): headers, authentication, links, attachments, signals
    #[command(
        after_help = "Never fetches a URL, never opens an attachment beyond hashing its bytes, never executes anything. Reports the headers (From, Reply-To, Return-Path, To, Cc, Subject, Date, Message-ID, encoded words decoded), the SPF, DKIM and DMARC results the receiving server recorded (only as trustworthy as that server), the Received chain oldest first, decoded text and HTML bodies, links (for HTML anchors the visible text and the real target), attachments (name, type, size, SHA-256, MD5), indicators, and signals: fixed ids such as reply-to-differs, display-name-spoof, spf-fail, link-text-mismatch, ip-url, double-extension, macro-attachment, each with the evidence that set it. No verdict: the triage decides. Text output is defanged; --json keeps the original values and prints an array with one report per file. Bounded on hostile input: nesting depth, parts, sizes and counts are capped, and anything cut off is listed under notes."
    )]
    Email(EmailArgs),
}

#[derive(Args)]
pub struct EmailArgs {
    /// Saved messages to analyse (.eml, RFC 5322 with MIME)
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Print JSON (an array, one report per file)
    #[arg(long)]
    json: bool,
}

/// `indra ioc email`: read each file, analyse it, print. A file that cannot
/// be read, or is not a message, is reported on stderr and makes the exit code 1.
fn run_email(a: EmailArgs) -> Result<ExitCode, String> {
    use crate::deck::email;
    use std::io::Read;
    let mut reports = Vec::new();
    let mut failed = false;
    for f in &a.files {
        let mut buf = Vec::new();
        let read = std::fs::File::open(f)
            .and_then(|h| h.take(email::MAX_INPUT as u64 + 1).read_to_end(&mut buf));
        if let Err(e) = read {
            eprintln!("cannot read {}: {}", f.display(), e);
            failed = true;
            continue;
        }
        let mut r = email::analyze(&buf);
        if r.headers.count == 0 {
            eprintln!("{}: not an e-mail message (no headers found)", f.display());
            failed = true;
            continue;
        }
        r.file = Some(f.display().to_string());
        reports.push(r);
    }
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&reports).unwrap_or_default()
        );
    } else {
        for (i, r) in reports.iter().enumerate() {
            if i > 0 {
                println!("\n{}\n", "=".repeat(72));
            }
            print!("{}", email::render_text(r));
        }
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// How `indra ioc extract` prints.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ExtractFormat {
    Table,
    Json,
    Csv,
    Stix,
}

#[derive(Args)]
pub struct ExtractArgs {
    /// Files to read (default or "-": stdin)
    files: Vec<PathBuf>,
    /// Output format: table (default), json, csv (type,value,count,note) or stix (a STIX 2.1 bundle)
    #[arg(long, value_enum, conflicts_with_all = ["json", "csv"])]
    format: Option<ExtractFormat>,
    /// Print JSON (same as --format json)
    #[arg(long, conflicts_with = "csv")]
    json: bool,
    /// Print CSV (same as --format csv)
    #[arg(long)]
    csv: bool,
    /// Print values defanged (hxxp, [.])
    #[arg(long)]
    defang: bool,
    /// Only these types (comma-separated): ip, domain, url, hash, email, cve
    #[arg(long, value_delimiter = ',')]
    types: Vec<String>,
    /// Drop addresses that are not public (private, loopback, link-local, CGNAT, multicast, reserved, documentation)
    #[arg(long)]
    public_only: bool,
}

#[derive(Args)]
pub struct SweepArgs {
    #[command(flatten)]
    opts: crate::deck::cli::DeckOpts,
    /// The data source (a name from `indra siem list`)
    source: String,
    /// A file holding the indicators (default or "-": stdin)
    #[arg(long, value_name = "FILE")]
    iocs: Option<PathBuf>,
    /// Start: Unix seconds or 15m, 24h, 7d ago
    #[arg(long, default_value = "7d")]
    since: String,
    /// End (default now)
    #[arg(long)]
    until: Option<String>,
    /// Only these types (comma-separated): ip, domain, url, hash, email, cve
    #[arg(long, value_delimiter = ',')]
    types: Vec<String>,
    /// At most this many events per indicator (1 to 2000)
    #[arg(long, default_value_t = 100)]
    limit_per: usize,
    /// Print JSON
    #[arg(long)]
    json: bool,
}

fn read_stdin() -> Result<String, String> {
    use std::io::{IsTerminal, Read};
    if std::io::stdin().is_terminal() {
        return Err("no input: name a file, or pipe text in (for example `cat report.txt | indra ioc extract`)".into());
    }
    let mut b = Vec::new();
    std::io::stdin()
        .read_to_end(&mut b)
        .map_err(|e| format!("cannot read stdin: {}", e))?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

fn read_inputs(files: &[PathBuf]) -> Result<String, String> {
    if files.is_empty() {
        return read_stdin();
    }
    let mut out = String::new();
    for f in files {
        if f.as_os_str() == "-" {
            out.push_str(&read_stdin()?);
        } else {
            let b = std::fs::read(f).map_err(|e| format!("cannot read {}: {}", f.display(), e))?;
            out.push_str(&String::from_utf8_lossy(&b));
        }
        out.push('\n');
    }
    Ok(out)
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// The three output forms of `ioc extract`, as text.
pub fn render_extract(v: &[Indicator], json: bool, csv: bool, defanged: bool) -> String {
    let val = |i: &Indicator| {
        if defanged {
            defang(i.kind, &i.value)
        } else {
            i.value.clone()
        }
    };
    if json {
        let a: Vec<Value> = v.iter().map(|i| i.to_json(defanged)).collect();
        return serde_json::to_string_pretty(&a).unwrap_or_default() + "\n";
    }
    let mut o = String::new();
    if csv {
        o.push_str("type,value,count,note\n");
        for i in v {
            o.push_str(&format!(
                "{},{},{},{}\n",
                i.kind.as_str(),
                csv_field(&val(i)),
                i.count,
                csv_field(&i.note)
            ));
        }
        return o;
    }
    let w = v
        .iter()
        .map(|i| val(i).chars().count())
        .max()
        .unwrap_or(5)
        .clamp(5, 70);
    o.push_str(&format!(
        "{:<7} {:<w$} {:>5}  NOTE\n",
        "TYPE",
        "VALUE",
        "COUNT",
        w = w
    ));
    for i in v {
        o.push_str(&format!(
            "{:<7} {:<w$} {:>5}  {}\n",
            i.kind.as_str(),
            val(i),
            i.count,
            i.note,
            w = w
        ));
    }
    o
}

// ---- STIX 2.1 ---------------------------------------------------------------------------

/// A random (version 4) UUID, in its text form.
fn uuid4() -> Result<String, String> {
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

/// A STIX pattern string literal's content: backslash and single quote escaped.
fn stix_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

/// The STIX 2.1 pattern for an indicator, or None for a CVE (a vulnerability
/// object, not an indicator).
pub fn stix_pattern(i: &Indicator) -> Option<String> {
    let v = stix_escape(&i.value);
    Some(match i.kind {
        Kind::Ip => {
            let obj = if i.value.parse::<Ipv6Addr>().is_ok() {
                "ipv6-addr"
            } else {
                "ipv4-addr"
            };
            format!("[{}:value = '{}']", obj, v)
        }
        Kind::Domain => format!("[domain-name:value = '{}']", v),
        Kind::Url => format!("[url:value = '{}']", v),
        Kind::Email => format!("[email-addr:value = '{}']", v),
        Kind::Hash => {
            let algo = match i.note.as_str() {
                "md5" => "MD5",
                "sha1" => "SHA-1",
                "sha256" => "SHA-256",
                "sha512" => "SHA-512",
                _ => return None,
            };
            format!("[file:hashes.'{}' = '{}']", algo, v)
        }
        Kind::Cve => return None,
    })
}

/// A STIX 2.1 bundle: an `indicator` per IP, domain, URL, hash and e-mail
/// address, a `vulnerability` per CVE id. `now` is Unix seconds.
pub fn render_stix(v: &[Indicator], now: u64) -> Result<String, String> {
    // Millisecond precision, as STIX timestamps are usually written.
    let ts = crate::mem::time::format_unix(now).replace('Z', ".000Z");
    let mut objects: Vec<Value> = Vec::new();
    for i in v {
        if i.kind == Kind::Cve {
            objects.push(json!({
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": format!("vulnerability--{}", uuid4()?),
                "created": ts,
                "modified": ts,
                "name": i.value,
                "external_references": [{ "source_name": "cve", "external_id": i.value }],
            }));
        } else if let Some(p) = stix_pattern(i) {
            objects.push(json!({
                "type": "indicator",
                "spec_version": "2.1",
                "id": format!("indicator--{}", uuid4()?),
                "created": ts,
                "modified": ts,
                "name": i.value,
                "pattern": p,
                "pattern_type": "stix",
                "valid_from": ts,
            }));
        }
    }
    // A bundle has no spec_version in 2.1, and an empty list is not allowed.
    let mut bundle = json!({ "type": "bundle", "id": format!("bundle--{}", uuid4()?) });
    if !objects.is_empty() {
        bundle["objects"] = Value::Array(objects);
    }
    Ok(serde_json::to_string_pretty(&bundle).unwrap_or_default() + "\n")
}

pub fn run(a: IocArgs) -> Result<ExitCode, String> {
    match a.cmd {
        IocCmd::Email(e) => run_email(e),
        IocCmd::Extract(e) => {
            let kinds = parse_types(&e.types)?;
            let format = match e.format {
                Some(f) => f,
                None if e.json => ExtractFormat::Json,
                None if e.csv => ExtractFormat::Csv,
                None => ExtractFormat::Table,
            };
            if format == ExtractFormat::Stix && e.defang {
                return Err(
                    "--defang does not apply to --format stix (STIX holds the real values)".into(),
                );
            }
            let text = read_inputs(&e.files)?;
            let mut v = extract(&text);
            only_types(&mut v, &kinds);
            if e.public_only {
                public_only(&mut v);
            }
            let table = format == ExtractFormat::Table;
            if v.is_empty() && table {
                eprintln!("No indicators found.");
                return Ok(ExitCode::SUCCESS);
            }
            match format {
                ExtractFormat::Stix => {
                    print!("{}", render_stix(&v, crate::deck::engage::now())?);
                    eprintln!("{} indicator(s)", v.len());
                }
                _ => {
                    let (json, csv) = (format == ExtractFormat::Json, format == ExtractFormat::Csv);
                    print!("{}", render_extract(&v, json, csv, e.defang));
                    if table {
                        eprintln!("{} indicator(s)", v.len());
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        IocCmd::Sweep(s) => {
            let kinds = parse_types(&s.types)?;
            let settings = crate::deck::cli::load_read_only(s.opts)?;
            let now = crate::deck::engage::now();
            let from = siem::parse_time(&s.since, now)?;
            let to = match &s.until {
                Some(u) => siem::parse_time(u, now)?,
                None => now,
            };
            if to <= from {
                return Err("until must be after since".into());
            }
            let src = siem::source(&settings, &s.source)?;
            let text = match &s.iocs {
                Some(f) => read_inputs(std::slice::from_ref(f))?,
                None => read_stdin()?,
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let r = rt.block_on(sweep_text(&src, &text, &kinds, from, to, s.limit_per))?;
            if s.json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
            } else {
                print!("{}", render_sweep(&r));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(text: &str, k: Kind) -> Vec<String> {
        extract(text)
            .into_iter()
            .filter(|i| i.kind == k)
            .map(|i| i.value)
            .collect()
    }

    #[test]
    fn refangs_the_usual_disguises() {
        assert_eq!(
            refang("hxxps[:]//evil[.]example(.)com/a{.}php and hXXp://x[dot]org"),
            "https://evil.example.com/a.php and http://x.org"
        );
        assert_eq!(
            refang("bob[at]corp[.]io, eve[@]corp.io"),
            "bob@corp.io, eve@corp.io"
        );
        assert_eq!(refang("hxxp[://]a.b"), "http://a.b");
        assert_eq!(refang("nohxxp here"), "nohxxp here");
    }

    #[test]
    fn defangs_for_display() {
        assert_eq!(
            defang(Kind::Url, "https://a.example.com/x.php"),
            "hxxps://a[.]example[.]com/x[.]php"
        );
        assert_eq!(defang(Kind::Ip, "1.2.3.4"), "1[.]2[.]3[.]4");
        assert_eq!(defang(Kind::Email, "a@b.io"), "a[@]b[.]io");
        assert_eq!(defang(Kind::Hash, "abc"), "abc");
        assert_eq!(refang(&defang(Kind::Url, "http://a.io/p")), "http://a.io/p");
    }

    #[test]
    fn ipv4_true_and_false_cases() {
        assert_eq!(
            vals("seen 8.8.8.8 and 10.0.0.1, then 1.1.1.1.", Kind::Ip),
            vec!["1.1.1.1", "10.0.0.1", "8.8.8.8"]
        );
        assert!(vals("version 1.2.3.4567 build", Kind::Ip).is_empty());
        assert!(vals("v1.2.3.4", Kind::Ip).is_empty());
        assert!(vals("1.2.3.4.5", Kind::Ip).is_empty());
        assert!(vals("256.1.1.1 and 1.2.3.999", Kind::Ip).is_empty());
        assert!(vals("01.02.03.04", Kind::Ip).is_empty());
        assert!(vals("1234.5.6.7", Kind::Ip).is_empty());
        assert_eq!(vals("ip=203.0.113.9:443", Kind::Ip), vec!["203.0.113.9"]);
        assert_eq!(vals("185[.]220[.]101[.]4", Kind::Ip), vec!["185.220.101.4"]);
    }

    #[test]
    fn ipv6_true_and_false_cases() {
        assert_eq!(vals("peer 2001:DB8::1 up", Kind::Ip), vec!["2001:db8::1"]);
        assert_eq!(
            vals("[2606:4700:4700::1111]:443", Kind::Ip),
            vec!["2606:4700:4700::1111"]
        );
        assert_eq!(vals("lo ::1.", Kind::Ip), vec!["::1"]);
        assert!(vals("std::vec and fmt::Display", Kind::Ip).is_empty());
        assert!(vals("at 12:34:56 mac 00:11:22:33:44:55", Kind::Ip).is_empty());
    }

    #[test]
    fn ip_classes() {
        let c = |s: &str| class_v4(s.parse().unwrap());
        assert_eq!(c("10.1.2.3"), "private");
        assert_eq!(c("172.16.0.1"), "private");
        assert_eq!(c("172.32.0.1"), "public");
        assert_eq!(c("192.168.1.1"), "private");
        assert_eq!(c("127.0.0.1"), "loopback");
        assert_eq!(c("169.254.1.1"), "link-local");
        assert_eq!(c("100.64.0.1"), "CGNAT");
        assert_eq!(c("100.128.0.1"), "public");
        assert_eq!(c("224.0.0.1"), "multicast");
        assert_eq!(c("240.0.0.1"), "reserved");
        assert_eq!(c("255.255.255.255"), "reserved");
        assert_eq!(c("0.0.0.0"), "reserved");
        assert_eq!(c("192.0.2.5"), "documentation");
        assert_eq!(c("198.51.100.5"), "documentation");
        assert_eq!(c("203.0.113.5"), "documentation");
        assert_eq!(c("8.8.8.8"), "public");
        let c6 = |s: &str| class_v6(s.parse().unwrap());
        assert_eq!(c6("::1"), "loopback");
        assert_eq!(c6("fe80::1"), "link-local");
        assert_eq!(c6("fd00::1"), "private");
        assert_eq!(c6("ff02::1"), "multicast");
        assert_eq!(c6("2001:db8::1"), "documentation");
        assert_eq!(c6("2606:4700::1"), "public");
        assert_eq!(c6("::ffff:10.0.0.1"), "private");
    }

    #[test]
    fn urls_and_their_hosts() {
        let t = "See hxxps://evil[.]example[.]com/a/b.php?x=1, (http://10.0.0.5:8080/p) and ftp://files.example.org/x.";
        assert_eq!(
            vals(t, Kind::Url),
            vec![
                "ftp://files.example.org/x",
                "http://10.0.0.5:8080/p",
                "https://evil.example.com/a/b.php?x=1"
            ]
        );
        let d = vals(t, Kind::Domain);
        assert!(d.contains(&"evil.example.com".to_string()));
        assert!(d.contains(&"files.example.org".to_string()));
        // The host of a URL is a domain even with a file-like TLD.
        assert_eq!(
            vals("http://payload.zip/x", Kind::Domain),
            vec!["payload.zip"]
        );
        assert_eq!(
            vals("http://user:pw@host.example.com:81/", Kind::Domain),
            vec!["host.example.com"]
        );
        assert!(vals("http:///nohost", Kind::Url).is_empty());
    }

    #[test]
    fn domains_true_and_false_cases() {
        assert_eq!(
            vals("beacon to Evil.Example.COM now", Kind::Domain),
            vec!["evil.example.com"]
        );
        for no in [
            "file.exe",
            "run setup.dll",
            "config.yml",
            "notes.md",
            "a.txt",
            "main.py",
            "lib.rs",
            "app.js",
            "build.zip",
            "x.tar.gz",
            "script.sh",
            "report.pdf",
            "e.g. this",
            "1.2.3",
            "node.js",
        ] {
            assert!(vals(no, Kind::Domain).is_empty(), "{}", no);
        }
        assert!(vals("foo_bar.com", Kind::Domain).is_empty());
        let d = vals("john.smith@corp.com", Kind::Domain);
        assert!(d.contains(&"corp.com".to_string()));
        assert!(!d.contains(&"john.smith".to_string()));
        assert!(vals("x.unknowntld", Kind::Domain).is_empty());
        assert_eq!(
            vals("a.b.example.co.uk.", Kind::Domain),
            vec!["a.b.example.co.uk"]
        );
    }

    #[test]
    fn hashes_true_and_false_cases() {
        let md5 = "d41d8cd98f00b204e9800998ecf8427e";
        let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let sha512 = format!("{}{}", sha256, sha256);
        let t = format!("{} {} {}\n{}", md5.to_uppercase(), sha1, sha256, sha512);
        let h = extract(&t);
        let notes: Vec<(&str, &str)> = h
            .iter()
            .filter(|i| i.kind == Kind::Hash)
            .map(|i| (i.note.as_str(), i.value.as_str()))
            .collect();
        assert_eq!(notes.len(), 4);
        assert!(notes.contains(&("md5", md5)), "lower-cased");
        assert!(notes.contains(&("sha1", sha1)));
        assert!(notes.contains(&("sha256", sha256)));
        assert!(notes.iter().any(|n| n.0 == "sha512"));
        // Inside a longer run, or with a non-hex neighbour: not a hash.
        assert!(vals(&format!("{}ab", md5), Kind::Hash).is_empty());
        assert!(vals(&format!("{}g", md5), Kind::Hash).is_empty());
        assert!(vals(&format!("{}{}", md5, &md5[..10]), Kind::Hash).is_empty());
        assert!(vals(&"1".repeat(32), Kind::Hash).is_empty(), "all digits");
        assert!(vals("deadbeef", Kind::Hash).is_empty());
        assert_eq!(
            vals(&format!("sha256:{}", sha256), Kind::Hash),
            vec![sha256]
        );
    }

    #[test]
    fn emails_and_cves() {
        assert_eq!(
            vals(
                "Mail Bob.Jones+x@Example.COM, or eve[at]corp[.]io; not a@b.exe or http://u@host.com/",
                Kind::Email
            ),
            vec!["bob.jones+x@example.com", "eve@corp.io"]
        );
        assert_eq!(
            vals("cve-2024-3094 and CVE-2021-44228, CVE-24-1 no", Kind::Cve),
            vec!["CVE-2021-44228", "CVE-2024-3094"]
        );
    }

    #[test]
    fn counts_dedupe_sort_and_filters() {
        let t = "1.1.1.1 EVIL.com evil.com evil.com 8.8.8.8 8.8.8.8 10.0.0.1 CVE-2024-0001";
        let v = extract(t);
        let kinds: Vec<Kind> = v.iter().map(|i| i.kind).collect();
        assert_eq!(
            kinds,
            vec![Kind::Ip, Kind::Ip, Kind::Ip, Kind::Domain, Kind::Cve]
        );
        assert_eq!(
            (v[0].value.as_str(), v[0].count),
            ("8.8.8.8", 2),
            "most first"
        );
        let d = v.iter().find(|i| i.kind == Kind::Domain).unwrap();
        assert_eq!((d.value.as_str(), d.count), ("evil.com", 3));
        let mut p = v.clone();
        public_only(&mut p);
        assert!(!p.iter().any(|i| i.value == "10.0.0.1"));
        assert_eq!(p.len(), v.len() - 1);
        let mut o = v.clone();
        only_types(&mut o, &[Kind::Cve]);
        assert_eq!(o.len(), 1);
        let mut u = extract("http://192.168.0.1/x http://localhost/ https://good.example.com/");
        public_only(&mut u);
        assert_eq!(u.iter().filter(|i| i.kind == Kind::Url).count(), 1);
    }

    #[test]
    fn types_are_parsed() {
        assert_eq!(
            parse_types(&["ip,domain".into(), "cve".into()]).unwrap(),
            vec![Kind::Ip, Kind::Domain, Kind::Cve]
        );
        assert_eq!(parse_types(&[]).unwrap().len(), 6);
        assert!(parse_types(&["ipv9".into()]).is_err());
    }

    #[test]
    fn a_messy_sample() {
        let t = "Alert from hxxp://bad[.]example[.]net/dl/setup.exe (SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855).\n\
                 Beacon 203.0.113.50 -> c2[.]example[.]org, server v2.4.1.1234 on 10.0.0.9. File notes.txt, run.sh, lib.dll.\n\
                 Reported by soc[at]corp[.]example[.]com, tracking CVE-2024-3094.";
        let v = extract(t);
        let has = |k: Kind, s: &str| v.iter().any(|i| i.kind == k && i.value == s);
        assert!(has(Kind::Url, "http://bad.example.net/dl/setup.exe"));
        assert!(has(Kind::Domain, "bad.example.net"));
        assert!(has(Kind::Domain, "c2.example.org"));
        assert!(has(Kind::Ip, "203.0.113.50"));
        assert!(has(Kind::Ip, "10.0.0.9"));
        assert!(has(Kind::Email, "soc@corp.example.com"));
        assert!(has(Kind::Cve, "CVE-2024-3094"));
        assert!(!v.iter().any(|i| i.value.contains("2.4.1")));
        assert!(!v.iter().any(|i| i.kind == Kind::Domain
            && ["notes.txt", "run.sh", "lib.dll", "setup.exe"].contains(&i.value.as_str())));
    }

    #[test]
    fn output_forms() {
        let v = extract("evil.com 1.2.3.4 hxxp://x.io/a,b");
        let j: Value = serde_json::from_str(&render_extract(&v, true, false, false)).unwrap();
        assert!(j
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["type"] == "ip" && i["value"] == "1.2.3.4" && i["count"] == 1));
        let c = render_extract(&v, false, true, true);
        assert!(c.starts_with("type,value,count,note\n"));
        assert!(c.contains("ip,1[.]2[.]3[.]4,1,public"));
        assert!(c.contains("\"hxxp://x[.]io/a,b\""), "{}", c);
        let t = render_extract(&v, false, false, false);
        assert!(t.starts_with("TYPE"));
        assert!(t.contains("evil.com"));
    }

    #[test]
    fn stix_bundle_is_well_formed() {
        let md5 = "d41d8cd98f00b204e9800998ecf8427e";
        let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let sha512 = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
        let text = format!(
            "1.2.3.4 2001:db8::1 evil.com hxxp://x.io/a a@b.org {} {} {} {} CVE-2024-3094",
            md5, sha1, sha256, sha512
        );
        let v = extract(&text);
        let j: Value = serde_json::from_str(&render_stix(&v, 1_700_000_000).unwrap()).unwrap();
        assert_eq!(j["type"], "bundle");
        assert!(j["id"].as_str().unwrap().starts_with("bundle--"));
        assert!(j.get("spec_version").is_none());
        let objs = j["objects"].as_array().unwrap();
        assert_eq!(objs.len(), v.len());
        let pat = |p: &str| objs.iter().any(|o| o["pattern"] == p);
        assert!(pat("[ipv4-addr:value = '1.2.3.4']"));
        assert!(pat("[ipv6-addr:value = '2001:db8::1']"));
        assert!(pat("[domain-name:value = 'evil.com']"));
        assert!(pat("[url:value = 'http://x.io/a']"), "{:?}", objs);
        assert!(pat("[email-addr:value = 'a@b.org']"));
        assert!(pat(&format!("[file:hashes.'MD5' = '{}']", md5)));
        assert!(pat(&format!("[file:hashes.'SHA-1' = '{}']", sha1)));
        assert!(pat(&format!("[file:hashes.'SHA-256' = '{}']", sha256)));
        assert!(pat(&format!("[file:hashes.'SHA-512' = '{}']", sha512)));
        let uuid = |id: &str, ty: &str| {
            let u = id.strip_prefix(&format!("{}--", ty)).unwrap();
            let b = u.as_bytes();
            u.len() == 36
                && [8, 13, 18, 23].iter().all(|i| b[*i] == b'-')
                && b[14] == b'4'
                && matches!(b[19], b'8' | b'9' | b'a' | b'b')
        };
        for o in objs {
            let ty = o["type"].as_str().unwrap();
            assert_eq!(o["spec_version"], "2.1");
            assert!(uuid(o["id"].as_str().unwrap(), ty), "{}", o["id"]);
            assert_eq!(o["created"], "2023-11-14T22:13:20.000Z");
            assert_eq!(o["modified"], o["created"]);
            if ty == "indicator" {
                assert_eq!(o["pattern_type"], "stix");
                assert_eq!(o["valid_from"], o["created"]);
            } else {
                assert_eq!(ty, "vulnerability");
                assert_eq!(o["name"], "CVE-2024-3094");
                assert_eq!(o["external_references"][0]["source_name"], "cve");
                assert_eq!(o["external_references"][0]["external_id"], "CVE-2024-3094");
            }
        }
        // Quotes and backslashes in a value are escaped.
        let odd = Indicator {
            kind: Kind::Url,
            value: "http://x.io/a'b\\c".into(),
            count: 1,
            note: String::new(),
        };
        assert_eq!(
            stix_pattern(&odd).unwrap(),
            "[url:value = 'http://x.io/a\\'b\\\\c']"
        );
        // Ids are unique, and an empty result is a bundle with no objects list.
        let ids: HashSet<&str> = objs.iter().map(|o| o["id"].as_str().unwrap()).collect();
        assert_eq!(ids.len(), objs.len());
        let e: Value = serde_json::from_str(&render_stix(&[], 0).unwrap()).unwrap();
        assert!(e.get("objects").is_none());
    }

    fn ev(ts: u64, host: &str) -> Event {
        Event {
            ts,
            source: "s".into(),
            host: host.into(),
            rule: String::new(),
            level: None,
            mitre: vec![],
            message: String::new(),
            raw: String::new(),
        }
    }

    #[test]
    fn sweep_rows_are_shaped() {
        let ind = |v: &str| Indicator {
            kind: Kind::Ip,
            value: v.into(),
            count: 1,
            note: "public".into(),
        };
        let evs = vec![
            ev(2_000_000, "b"),
            ev(1_000_000, "a"),
            ev(3_000_000, "b"),
            ev(0, "c"),
        ];
        let r = hit_row(&ind("1.2.3.4"), &evs, 100);
        assert_eq!((r.hits, r.at_limit), (4, false));
        assert_eq!(r.first_seen.as_deref(), Some("1970-01-01T00:16:40Z"));
        assert_eq!(r.last_seen.as_deref(), Some("1970-01-01T00:50:00Z"));
        assert_eq!(r.hosts, vec!["b", "a", "c"], "most frequent first");
        assert!(hit_row(&ind("1.2.3.4"), &evs, 4).at_limit);
        let none = hit_row(&ind("9.9.9.9"), &[], 100);
        assert_eq!((none.hits, none.first_seen.clone()), (0, None));
        let many: Vec<Event> = (0..8)
            .map(|i| ev(1000 * (i + 1), &format!("h{}", i)))
            .collect();
        assert_eq!(hit_row(&ind("1.1.1.1"), &many, 100).hosts.len(), 5);
        let (hit, miss) = shape(vec![
            hit_row(&ind("5.5.5.5"), &evs[..1], 100),
            none,
            hit_row(&ind("1.2.3.4"), &evs, 4),
        ]);
        assert_eq!(
            hit.iter().map(|h| h.value.as_str()).collect::<Vec<_>>(),
            vec!["1.2.3.4", "5.5.5.5"]
        );
        assert_eq!(miss.len(), 1);
        let rep = SweepReport {
            source: "x".into(),
            from: 0,
            to: 1000,
            limit_per: 4,
            searched: 3,
            left_out: 2,
            hits: hit,
            no_hits: miss,
        };
        let text = render_sweep(&rep);
        assert!(text.contains("4+"), "{}", text);
        assert!(text.contains("2 more indicator(s) were left out"));
        assert!(text.contains("1 indicator(s) with no hit: 9.9.9.9"));
    }

    #[test]
    fn sweep_text_strips_ansi_sequences_from_log_derived_cells() {
        let rep = SweepReport {
            source: "x".into(),
            from: 0,
            to: 1000,
            limit_per: 4,
            searched: 1,
            left_out: 0,
            hits: vec![SweepHit {
                kind: "ip".into(),
                value: "1.2.3.4".into(),
                hits: 2,
                at_limit: false,
                first_seen: None,
                last_seen: None,
                hosts: vec!["web\x1b[31m01\x1b[0m".into(), "db\x1b[2K\x1b[1;1H02".into()],
            }],
            no_hits: vec![],
        };
        let text = render_sweep(&rep);
        assert!(
            !text.contains('\x1b') && !text.contains("[31m") && !text.contains("[1;1H"),
            "{text}"
        );
        assert!(text.contains("web01, db02"), "{text}");
    }

    #[test]
    fn sweep_is_capped_and_quotes_its_phrase() {
        let text: String = (1..=250)
            .map(|i| format!("8.8.{}.{}\n", i % 250, i))
            .collect();
        let (v, left) = prepare(&text, &Kind::ALL);
        assert_eq!(
            (v.len(), left),
            (MAX_SWEEP, extract(&text).len() - MAX_SWEEP)
        );
        assert_eq!(phrase("elastic", "a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(phrase("files", "a\"b"), "\"ab\"");
        assert_eq!(phrase("splunk", "1.2.3.4"), "\"1.2.3.4\"");
    }

    #[test]
    fn sweep_runs_against_a_files_source() {
        let dir = std::env::temp_dir().join(format!("indra-ioc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = crate::deck::engage::now();
        let stamp = crate::mem::time::format_unix(now - 600);
        std::fs::write(
            dir.join("a.log"),
            format!(
                "{{\"@timestamp\":\"{s}\",\"host\":{{\"name\":\"web-1\"}},\"message\":\"conn to 203.0.113.50\"}}\n{{\"@timestamp\":\"{s}\",\"host\":{{\"name\":\"web-2\"}},\"message\":\"conn to 203.0.113.50\"}}\n",
                s = stamp
            ),
        )
        .unwrap();
        let cfg = siem::SiemCfg {
            name: "f".into(),
            kind: "files".into(),
            paths: vec![dir.join("*.log").display().to_string()],
            ..Default::default()
        };
        let vault = crate::deck::secrets::Vault::open(dir.join("secrets"));
        let src = siem::open(&cfg, &vault).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let r = rt
            .block_on(sweep_text(
                &src,
                "203.0.113.50 and 198.51.100.7",
                &Kind::ALL,
                now - 3600,
                now,
                100,
            ))
            .unwrap();
        assert_eq!(r.searched, 2);
        assert_eq!((r.hits.len(), r.hits[0].hits), (1, 2));
        assert_eq!(r.hits[0].hosts, vec!["web-1", "web-2"]);
        assert_eq!(r.no_hits[0].value, "198.51.100.7");
        assert!(rt
            .block_on(sweep_text(
                &src,
                "no indicators here",
                &Kind::ALL,
                now - 3600,
                now,
                100
            ))
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
