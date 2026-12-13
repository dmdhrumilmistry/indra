//! Static analysis of a saved e-mail (RFC 5322 with MIME): `indra ioc email`.
//!
//! It never fetches a URL, never opens an attachment beyond hashing its
//! bytes and never executes anything. The input is hostile by definition, so
//! every step is bounded: the input size, the header bytes and count, the
//! MIME nesting depth, the number of parts, the text analysed per part and the
//! number of links, recipients and hops. Nothing here panics on any byte
//! sequence (no indexing past a checked length, no unwrap on input-derived
//! values). Where something is cut off or cannot be read, the report says so
//! in `notes`.
//!
//! The parser is written here (no MIME crate): the subset a triage needs is
//! small, and the walk has to stay bounded and total.
//!
//! The report gives facts and `signals` (fixed ids, each with the evidence
//! that set it). It gives no verdict: the triage skill decides.

use crate::deck::ioc::{self, Kind};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::OnceLock;

/// The most input bytes read; the rest is ignored (and said so).
pub const MAX_INPUT: usize = 64 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_HEADERS: usize = 1000;
/// Nesting of multipart and message/rfc822 parts followed.
const MAX_DEPTH: usize = 10;
const MAX_PARTS: usize = 500;
/// Text analysed per body part (bytes of the decoded text).
const MAX_TEXT_PER_PART: usize = 2 * 1024 * 1024;
/// Decoded bytes over the whole message.
const MAX_DECODED_TOTAL: usize = 128 * 1024 * 1024;
const MAX_LINKS: usize = 500;
const MAX_ADDRS: usize = 200;
const MAX_RECEIVED: usize = 100;
const MAX_NOTES: usize = 50;
const MAX_CORPUS: usize = 4 * 1024 * 1024;
const MAX_AUTH: usize = 50;
/// Characters of a body kept in the report.
const BODY_PREVIEW: usize = 4000;

/// What the authentication headers are worth.
pub const AUTH_NOTE: &str = "Authentication-Results and Received-SPF are only as trustworthy as the server that added them: a sender can forge such a header. Trust the topmost ones, added by your own gateway.";

// ---- the report ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Addr {
    pub display: String,
    pub address: String,
    pub domain: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Headers {
    pub from: Vec<Addr>,
    pub reply_to: Vec<Addr>,
    pub return_path: String,
    pub to: Vec<Addr>,
    pub cc: Vec<Addr>,
    pub subject: String,
    pub date: String,
    /// UTC, ISO 8601, when the Date header parsed.
    pub date_iso: Option<String>,
    pub message_id: String,
    /// How many header lines were read.
    pub count: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AuthResult {
    /// spf, dkim, dmarc, arc, ...
    pub method: String,
    /// pass, fail, softfail, none, neutral, temperror, permerror, ...
    pub result: String,
    /// `authentication-results` or `received-spf`.
    pub source: String,
    /// The authserv-id that added it (Authentication-Results only).
    pub server: String,
    /// The domain it names (header.d, smtp.mailfrom, header.from), when given.
    pub domain: String,
    /// The clause as recorded, clipped.
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Authentication {
    pub results: Vec<AuthResult>,
    /// The summary per method: the topmost result (DKIM: a pass wins). Null: not recorded.
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
    /// Whether any Authentication-Results header was present.
    pub has_authentication_results: bool,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Hop {
    pub from: String,
    pub by: String,
    pub ip: String,
    /// public, private, documentation, ... (empty without an IP).
    pub ip_class: String,
    pub time: String,
    pub time_iso: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Body {
    /// `text` or `html`.
    pub kind: String,
    pub path: String,
    pub content_type: String,
    pub charset: String,
    /// Decoded size in bytes.
    pub size: usize,
    /// Readable text (HTML: the visible text), clipped.
    pub text: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Link {
    /// What the reader sees (anchors only).
    pub text: String,
    pub url: String,
    pub host: String,
    /// `anchor`, `form` or `text`.
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Attachment {
    pub path: String,
    pub filename: String,
    pub content_type: String,
    /// `attachment`, `inline` or empty.
    pub disposition: String,
    pub size: usize,
    pub sha256: String,
    pub md5: String,
    /// The decoded bytes hit the size cap: the hashes cover only what was read.
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmailIndicator {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub count: u64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Signal {
    pub id: String,
    pub description: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EmailReport {
    /// The file it came from (set by the caller).
    pub file: Option<String>,
    pub size: usize,
    pub sha256: String,
    pub headers: Headers,
    pub authentication: Authentication,
    /// The Received chain, oldest first.
    pub received: Vec<Hop>,
    /// Index into `received` of the first hop outside private address space.
    pub first_external_hop: Option<usize>,
    pub bodies: Vec<Body>,
    pub links: Vec<Link>,
    pub attachments: Vec<Attachment>,
    pub indicators: Vec<EmailIndicator>,
    pub signals: Vec<Signal>,
    /// Things that were cut off, could not be read or look wrong.
    pub notes: Vec<String>,
}

// ---- small helpers ------------------------------------------------------------------------

fn rx(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("a fixed pattern compiles"))
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut o: String = s.chars().take(n).collect();
        o.push_str("...");
        o
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// MD5 (RFC 1321), only to give an analyst the hash most feeds still use.
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32)
        .collect();
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let m: Vec<u32> = chunk
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = Vec::with_capacity(16);
    for v in [a0, b0, c0, d0] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    hex(&out)
}

#[derive(Default)]
struct Notes(Vec<String>);

impl Notes {
    fn add(&mut self, s: impl Into<String>) {
        let s = s.into();
        if self.0.len() < MAX_NOTES && !self.0.contains(&s) {
            self.0.push(s);
        }
    }
}

// ---- transfer encodings and charsets ------------------------------------------------------

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Lenient base64: bytes outside the alphabet are skipped, `=` ends the data,
/// a dangling partial group is kept as far as it goes. Returns the bytes and
/// whether the cap cut it short.
pub fn base64_decode(s: &[u8], cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity((s.len() / 4 * 3).min(cap));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s {
        if c == b'=' {
            break;
        }
        let Some(v) = b64_val(c) else { continue };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= cap {
                return (out, true);
            }
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (out, false)
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Quoted-printable. `header` turns `_` into a space (RFC 2047 Q words).
pub fn qp_decode(s: &[u8], header: bool, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(s.len().min(cap));
    let mut i = 0;
    while i < s.len() {
        if out.len() >= cap {
            return (out, true);
        }
        let c = s[i];
        if c == b'=' {
            if s.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if s.get(i + 1) == Some(&b'\r') && s.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if let (Some(h), Some(l)) = (
                s.get(i + 1).copied().and_then(hexval),
                s.get(i + 2).copied().and_then(hexval),
            ) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
            out.push(b'=');
        } else if header && c == b'_' {
            out.push(b' ');
        } else {
            out.push(c);
        }
        i += 1;
    }
    (out, false)
}

/// Decode a body by its Content-Transfer-Encoding.
fn decode_cte(body: &[u8], cte: &str, cap: usize) -> (Vec<u8>, bool) {
    match cte.trim().to_ascii_lowercase().as_str() {
        "base64" => base64_decode(body, cap),
        "quoted-printable" => qp_decode(body, false, cap),
        _ => {
            if body.len() > cap {
                (body[..cap].to_vec(), true)
            } else {
                (body.to_vec(), false)
            }
        }
    }
}

const CP1252_HIGH: [u32; 32] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
];

/// Bytes to text by charset name. Supported: UTF-8, US-ASCII, ISO-8859-1,
/// ISO-8859-15, Windows-1252 and UTF-16. Anything else is read as UTF-8 with
/// replacement characters, and `known` is false so the caller can say so.
pub fn decode_charset(b: &[u8], charset: &str) -> (String, bool) {
    let cs = charset.trim().trim_matches('"').to_ascii_lowercase();
    match cs.as_str() {
        "" | "utf-8" | "utf8" | "us-ascii" | "ascii" | "ansi_x3.4-1968" => {
            (String::from_utf8_lossy(b).into_owned(), true)
        }
        "iso-8859-1" | "latin1" | "latin-1" | "iso8859-1" | "l1" => {
            (b.iter().map(|&c| c as char).collect(), true)
        }
        "iso-8859-15" | "latin9" | "iso8859-15" => (
            b.iter()
                .map(|&c| match c {
                    0xA4 => '\u{20AC}',
                    0xA6 => '\u{0160}',
                    0xA8 => '\u{0161}',
                    0xB4 => '\u{017D}',
                    0xB8 => '\u{017E}',
                    0xBC => '\u{0152}',
                    0xBD => '\u{0153}',
                    0xBE => '\u{0178}',
                    _ => c as char,
                })
                .collect(),
            true,
        ),
        "windows-1252" | "cp1252" | "x-cp1252" => (
            b.iter()
                .map(|&c| {
                    if (0x80..0xA0).contains(&c) {
                        char::from_u32(CP1252_HIGH[(c - 0x80) as usize]).unwrap_or('\u{FFFD}')
                    } else {
                        c as char
                    }
                })
                .collect(),
            true,
        ),
        "utf-16" | "utf-16le" | "utf-16be" => {
            let be = cs == "utf-16be";
            let mut data = b;
            let mut be = be;
            if cs == "utf-16" {
                if data.starts_with(&[0xFE, 0xFF]) {
                    be = true;
                    data = &data[2..];
                } else if data.starts_with(&[0xFF, 0xFE]) {
                    data = &data[2..];
                }
            }
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| {
                    if be {
                        u16::from_be_bytes(*p)
                    } else {
                        u16::from_le_bytes(*p)
                    }
                })
                .collect();
            (String::from_utf16_lossy(&units), true)
        }
        _ => (String::from_utf8_lossy(b).into_owned(), false),
    }
}

/// RFC 2047 encoded words in a header value (`=?utf-8?B?...?=`, `=?...?Q?...?=`).
/// Whitespace between two adjacent encoded words is dropped.
pub fn decode_words(s: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = rx(
        &R,
        r"=\?([A-Za-z0-9_\-]{1,40})(?:\*[A-Za-z\-]+)?\?([bBqQ])\?([^?\s]*)\?=",
    );
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    let mut prev_word = false;
    for c in r.captures_iter(s) {
        let (Some(m), Some(cs), Some(enc), Some(txt)) = (c.get(0), c.get(1), c.get(2), c.get(3))
        else {
            continue;
        };
        let gap = &s[last..m.start()];
        if !(prev_word && gap.trim().is_empty()) {
            out.push_str(gap);
        }
        let bytes = if enc.as_str().eq_ignore_ascii_case("b") {
            base64_decode(txt.as_str().as_bytes(), 64 * 1024).0
        } else {
            qp_decode(txt.as_str().as_bytes(), true, 64 * 1024).0
        };
        out.push_str(&decode_charset(&bytes, cs.as_str()).0);
        last = m.end();
        prev_word = true;
    }
    out.push_str(&s[last..]);
    out
}

// ---- header and entity parsing ------------------------------------------------------------

type HeaderList = Vec<(String, String)>;

/// Split an entity at its first empty line: (header block, body).
fn split_entity(data: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0;
    while i < data.len() {
        let rest = &data[i..];
        if rest.starts_with(b"\r\n") {
            return (&data[..i], &data[i + 2..]);
        }
        if rest.starts_with(b"\n") {
            return (&data[..i], &data[i + 1..]);
        }
        match rest.iter().position(|&b| b == b'\n') {
            Some(p) => i += p + 1,
            None => break,
        }
    }
    (data, &[])
}

/// Unfold and parse a header block. Returns the headers and how many lines
/// were not headers.
fn parse_headers(block: &[u8]) -> (HeaderList, usize, bool) {
    let mut list: HeaderList = Vec::new();
    let mut malformed = 0;
    let mut capped = false;
    let mut cur: Option<(String, String)> = None;
    for (n, raw) in block.split(|&b| b == b'\n').enumerate() {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if let Some((_, v)) = cur.as_mut() {
                v.push(' ');
                v.push_str(String::from_utf8_lossy(line).trim());
            } else {
                malformed += 1;
            }
            continue;
        }
        if let Some(h) = cur.take() {
            list.push(h);
        }
        if list.len() >= MAX_HEADERS {
            capped = true;
            break;
        }
        match line.iter().position(|&b| b == b':') {
            Some(p) if p > 0 && line[..p].iter().all(|&b| (33..=126).contains(&b)) => {
                let name = String::from_utf8_lossy(&line[..p]).to_ascii_lowercase();
                let val = String::from_utf8_lossy(&line[p + 1..]).trim().to_string();
                cur = Some((name, val));
            }
            _ => {
                // An mbox "From " line on the first line is not worth a note.
                if !(n == 0 && line.starts_with(b"From ")) {
                    malformed += 1;
                }
            }
        }
    }
    if let Some(h) = cur.take() {
        if list.len() < MAX_HEADERS {
            list.push(h);
        } else {
            capped = true;
        }
    }
    (list, malformed, capped)
}

fn get<'a>(h: &'a HeaderList, name: &str) -> Option<&'a str> {
    h.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn get_all<'a>(h: &'a HeaderList, name: &'a str) -> impl Iterator<Item = &'a str> {
    h.iter()
        .filter(move |(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Split on `sep` outside quotes, parentheses and angle brackets.
fn split_outside(s: &str, sep: char, brackets: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quote, mut paren, mut angle) = (false, 0u32, false);
    let mut esc = false;
    for c in s.chars() {
        if esc {
            cur.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' if quote => {
                cur.push(c);
                esc = true;
                continue;
            }
            '"' => quote = !quote,
            '(' if !quote && brackets => paren += 1,
            ')' if !quote && brackets => paren = paren.saturating_sub(1),
            '<' if !quote && brackets => angle = true,
            '>' if !quote && brackets => angle = false,
            _ => {}
        }
        if c == sep && !quote && paren == 0 && !angle {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        let mut o = String::new();
        let mut esc = false;
        for c in inner.chars() {
            if esc {
                o.push(c);
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else {
                o.push(c);
            }
        }
        o
    } else {
        t.to_string()
    }
}

fn domain_of(addr: &str) -> String {
    match addr.rfind('@') {
        Some(p) => addr[p + 1..]
            .trim()
            .trim_matches(|c: char| c == '>' || c == '<' || c == ';' || c == '.')
            .to_ascii_lowercase(),
        None => String::new(),
    }
}

fn strip_comments(s: &str) -> String {
    let (mut depth, mut quote) = (0u32, false);
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' if depth == 0 => {
                quote = !quote;
                o.push(c);
            }
            '(' if !quote => depth += 1,
            ')' if !quote && depth > 0 => depth -= 1,
            _ if depth == 0 => o.push(c),
            _ => {}
        }
    }
    o
}

/// Parse an address-list header. The flag is true for a hidden recipient
/// list (`undisclosed-recipients:;`).
fn parse_addrs(v: &str) -> (Vec<Addr>, bool) {
    let mut out = Vec::new();
    let mut hidden = false;
    for raw in split_outside(v, ',', true) {
        if out.len() >= MAX_ADDRS {
            break;
        }
        let mut item = raw.trim().to_string();
        if item.is_empty() {
            continue;
        }
        let compact: String = item.to_ascii_lowercase().split_whitespace().collect();
        if compact.contains("undisclosed-recipients") || compact.contains("recipientlistsuppressed")
        {
            hidden = true;
            continue;
        }
        // A group prefix `Team: a@x`.
        if let Some(p) = item.find(':') {
            if !item[..p].contains(['@', '<', '"']) {
                item = item[p + 1..].to_string();
            }
        }
        item = item.trim().trim_end_matches(';').trim().to_string();
        if item.is_empty() {
            continue;
        }
        let (display, address) = if let (Some(s), Some(e)) = (item.rfind('<'), item.rfind('>')) {
            if s < e {
                (item[..s].to_string(), item[s + 1..e].to_string())
            } else {
                (String::new(), item.clone())
            }
        } else {
            // `a@x (Display Name)`
            let comment = item
                .find('(')
                .and_then(|s| {
                    item.rfind(')')
                        .filter(|e| *e > s)
                        .map(|e| item[s + 1..e].to_string())
                })
                .unwrap_or_default();
            (comment, strip_comments(&item))
        };
        let address = address.trim().to_string();
        let display = decode_words(&unquote(&strip_comments(&display)));
        out.push(Addr {
            domain: domain_of(&address),
            address,
            display: display.trim().to_string(),
        });
    }
    (out, hidden)
}

// ---- dates --------------------------------------------------------------------------------

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// An RFC 5322 date to Unix seconds. `None` when it does not parse.
pub fn parse_date(s: &str) -> Option<u64> {
    let s = strip_comments(s);
    let s = match s.find(',') {
        Some(p) if p < 5 => &s[p + 1..],
        _ => &s[..],
    };
    let t: Vec<&str> = s.split_whitespace().collect();
    if t.len() < 4 {
        return None;
    }
    let day: i64 = t[0].parse().ok()?;
    let mon = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|m| t[1].to_ascii_lowercase().starts_with(m))? as i64
        + 1;
    let mut year: i64 = t[2].parse().ok()?;
    if year < 50 {
        year += 2000;
    } else if year < 100 {
        year += 1900;
    }
    let mut hms = t[3].split(':');
    let h: i64 = hms.next()?.parse().ok()?;
    let mi: i64 = hms.next()?.parse().ok()?;
    let se: i64 = hms.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    if !(1..=31).contains(&day) || h > 23 || mi > 59 || se > 60 || !(1970..=9999).contains(&year) {
        return None;
    }
    let mut off = 0i64;
    if let Some(z) = t.get(4) {
        let zb = z.as_bytes();
        if zb.len() == 5
            && (zb[0] == b'+' || zb[0] == b'-')
            && zb[1..].iter().all(u8::is_ascii_digit)
        {
            let hh: i64 = z[1..3].parse().ok()?;
            let mm: i64 = z[3..5].parse().ok()?;
            off = (hh * 3600 + mm * 60) * if zb[0] == b'-' { -1 } else { 1 };
        }
    }
    let secs = days_from_civil(year, mon, day) * 86400 + h * 3600 + mi * 60 + se - off;
    u64::try_from(secs).ok()
}

fn iso(secs: u64) -> String {
    crate::mem::time::format_unix(secs)
}

// ---- MIME parameters ----------------------------------------------------------------------

#[derive(Debug, Default)]
struct CType {
    main: String,
    sub: String,
    params: Vec<(String, String)>,
}

impl CType {
    fn param(&self, k: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
    fn essence(&self) -> String {
        format!("{}/{}", self.main, self.sub)
    }
}

fn pct_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hexval),
                b.get(i + 2).copied().and_then(hexval),
            ) {
                o.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        o.push(b[i]);
        i += 1;
    }
    o
}

/// `k=v; k="v"; name*=utf-8''%41; name*0=...; name*1=...` (RFC 2231 included).
fn parse_params(s: &str) -> Vec<(String, String)> {
    struct E {
        base: String,
        idx: usize,
        ext: bool,
        val: String,
    }
    let mut ents: Vec<E> = Vec::new();
    for piece in split_outside(s, ';', false).into_iter().take(64) {
        let Some(p) = piece.find('=') else { continue };
        let key = piece[..p].trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let val = unquote(&piece[p + 1..]);
        let ext = key.ends_with('*');
        let k = key.trim_end_matches('*');
        let (base, idx) = match k.rfind('*') {
            Some(q) => match k[q + 1..].parse::<usize>() {
                Ok(n) => (k[..q].to_string(), n),
                Err(_) => (k.to_string(), 0),
            },
            None => (k.to_string(), 0),
        };
        ents.push(E {
            base,
            idx,
            ext,
            val,
        });
    }
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for e in &ents {
        if seen.contains(&e.base) {
            continue;
        }
        seen.push(e.base.clone());
        let mut group: Vec<&E> = ents.iter().filter(|x| x.base == e.base).collect();
        group.sort_by_key(|x| x.idx);
        if group.len() == 1 && !group[0].ext {
            out.push((e.base.clone(), group[0].val.clone()));
            continue;
        }
        let mut bytes: Vec<u8> = Vec::new();
        let mut charset = String::new();
        for (n, g) in group.iter().enumerate() {
            if g.ext {
                let mut v = g.val.as_str();
                if n == 0 {
                    let parts: Vec<&str> = v.splitn(3, '\'').collect();
                    if parts.len() == 3 {
                        charset = parts[0].to_string();
                        v = parts[2];
                    }
                }
                bytes.extend(pct_decode(v));
            } else {
                bytes.extend(g.val.as_bytes());
            }
            if bytes.len() > 4096 {
                break;
            }
        }
        out.push((e.base.clone(), decode_charset(&bytes, &charset).0));
    }
    out
}

fn parse_ctype(v: &str) -> CType {
    let (head, rest) = match v.find(';') {
        Some(p) => (&v[..p], &v[p + 1..]),
        None => (v, ""),
    };
    let head = head.trim().to_ascii_lowercase();
    let (main, sub) = match head.split_once('/') {
        Some((m, s)) => (m.trim().to_string(), s.trim().to_string()),
        None => (head, String::new()),
    };
    CType {
        main,
        sub,
        params: parse_params(rest),
    }
}

// ---- HTML ---------------------------------------------------------------------------------

fn html_unescape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        o.push_str(&rest[..p]);
        rest = &rest[p..];
        let end = rest
            .char_indices()
            .take(12)
            .find(|(_, c)| *c == ';')
            .map(|(i, _)| i);
        let Some(e) = end else {
            o.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..e];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => ent
                .strip_prefix('#')
                .and_then(|n| {
                    if let Some(h) = n.strip_prefix(['x', 'X']) {
                        u32::from_str_radix(h, 16).ok()
                    } else {
                        n.parse::<u32>().ok()
                    }
                })
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                o.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                o.push('&');
                rest = &rest[1..];
            }
        }
    }
    o.push_str(rest);
    o
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The text a reader of the HTML sees, roughly: no scripts, styles, comments or tags.
pub fn html_text(html: &str) -> String {
    static C: OnceLock<Regex> = OnceLock::new();
    static SC: OnceLock<Regex> = OnceLock::new();
    static ST: OnceLock<Regex> = OnceLock::new();
    static BR: OnceLock<Regex> = OnceLock::new();
    static TAG: OnceLock<Regex> = OnceLock::new();
    let t = rx(&C, r"(?s)<!--.*?-->").replace_all(html, " ");
    let t = rx(&SC, r"(?is)<script\b.*?</script\s*>").replace_all(&t, " ");
    let t = rx(&ST, r"(?is)<style\b.*?</style\s*>").replace_all(&t, " ");
    let t = rx(&BR, r"(?i)<\s*(?:br|/p|/div|/tr|/li|/h[1-6])\b[^>]*>").replace_all(&t, "\n");
    let t = rx(&TAG, r"(?s)<[^>]*>").replace_all(&t, " ");
    let t = html_unescape(&t);
    t.lines()
        .map(collapse_ws)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_zero_width(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !matches!(
                *c,
                '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}'
            )
        })
        .collect()
}

fn clean_url(u: &str) -> String {
    strip_zero_width(&html_unescape(u))
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// Anchors (text and target) and form actions of an HTML part.
fn html_links(html: &str, out: &mut Vec<Link>) {
    static A: OnceLock<Regex> = OnceLock::new();
    static HREF: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    static ACT: OnceLock<Regex> = OnceLock::new();
    let a = rx(&A, r"(?is)<a\b([^>]*)>(.*?)</a\s*>");
    let href = rx(
        &HREF,
        r#"(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
    );
    for c in a.captures_iter(html) {
        if out.len() >= MAX_LINKS {
            return;
        }
        let (Some(attrs), Some(inner)) = (c.get(1), c.get(2)) else {
            continue;
        };
        let Some(h) = href.captures(attrs.as_str()) else {
            continue;
        };
        let raw = h
            .get(1)
            .or(h.get(2))
            .or(h.get(3))
            .map(|m| m.as_str())
            .unwrap_or("");
        let url = clean_url(raw);
        if url.is_empty() {
            continue;
        }
        let text = collapse_ws(&strip_zero_width(&html_text(inner.as_str())));
        push_link(
            out,
            Link {
                text: clip(&text, 300),
                host: url_host(&url).unwrap_or_default(),
                url,
                kind: "anchor".into(),
            },
        );
    }
    let form = rx(&FORM, r"(?is)<form\b([^>]*)>");
    let act = rx(
        &ACT,
        r#"(?is)\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
    );
    for c in form.captures_iter(html) {
        if out.len() >= MAX_LINKS {
            return;
        }
        let Some(attrs) = c.get(1) else { continue };
        if let Some(h) = act.captures(attrs.as_str()) {
            let raw = h
                .get(1)
                .or(h.get(2))
                .or(h.get(3))
                .map(|m| m.as_str())
                .unwrap_or("");
            let url = clean_url(raw);
            if !url.is_empty() {
                push_link(
                    out,
                    Link {
                        text: String::new(),
                        host: url_host(&url).unwrap_or_default(),
                        url,
                        kind: "form".into(),
                    },
                );
            }
        }
    }
}

fn push_link(out: &mut Vec<Link>, l: Link) {
    if out.len() < MAX_LINKS
        && !out
            .iter()
            .any(|x| x.url == l.url && (l.kind == "text" || (x.text == l.text && x.kind == l.kind)))
    {
        out.push(l);
    }
}

/// The host of an http(s) or ftp URL, lower case; `None` for other schemes or no host.
pub fn url_host(url: &str) -> Option<String> {
    let lower = url.trim().to_ascii_lowercase();
    let rest = ["https://", "http://", "ftp://"]
        .iter()
        .find_map(|p| lower.strip_prefix(p))?;
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit('@').next().unwrap_or("");
    let host = if let Some(r) = auth.strip_prefix('[') {
        r.split(']').next().unwrap_or("")
    } else {
        auth.split(':').next().unwrap_or("")
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn text_links(text: &str, out: &mut Vec<Link>) {
    static U: OnceLock<Regex> = OnceLock::new();
    let r = rx(&U, r#"(?i)\bhttps?://[^\s<>"'`]+"#);
    for m in r.find_iter(text) {
        if out.len() >= MAX_LINKS {
            return;
        }
        let url = m
            .as_str()
            .trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}', '>']);
        let url = clean_url(url);
        if let Some(host) = url_host(&url) {
            push_link(
                out,
                Link {
                    text: String::new(),
                    url,
                    host,
                    kind: "text".into(),
                },
            );
        }
    }
}

// ---- the MIME walk ------------------------------------------------------------------------

struct Walk {
    parts: usize,
    decoded: usize,
    notes: Notes,
    bodies: Vec<Body>,
    /// The full text of each body, for the indicator corpus.
    texts: Vec<String>,
    links: Vec<Link>,
    attachments: Vec<Attachment>,
}

fn file_name(ct: &CType, disp: Option<&str>) -> String {
    let d = disp.map(|v| {
        let p = v.find(';').map(|p| &v[p + 1..]).unwrap_or("");
        parse_params(p)
    });
    let raw = d
        .as_ref()
        .and_then(|d| {
            d.iter()
                .find(|(k, _)| k == "filename")
                .map(|(_, v)| v.clone())
        })
        .or_else(|| ct.param("name").map(str::to_string))
        .unwrap_or_default();
    decode_words(&raw)
}

fn disposition_kind(disp: Option<&str>) -> String {
    let d = disp
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match d.as_str() {
        "attachment" | "inline" => d,
        _ => String::new(),
    }
}

/// The parts of a multipart body, between its boundary lines. A missing
/// closing boundary is tolerated; text before the first boundary is ignored.
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delim = format!("--{}", boundary);
    let d = delim.as_bytes();
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0;
    while i <= body.len() {
        let line_end = body[i..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| i + p)
            .unwrap_or(body.len());
        let line = &body[i..line_end];
        let line_nocr = line.strip_suffix(b"\r").unwrap_or(line);
        let mut hit = None;
        if line_nocr.starts_with(d) {
            let tail = &line_nocr[d.len()..];
            if tail.iter().all(|&b| b == b' ' || b == b'\t') {
                hit = Some(false);
            } else if tail.starts_with(b"--") && tail[2..].iter().all(|&b| b == b' ' || b == b'\t')
            {
                hit = Some(true);
            }
        }
        if let Some(closing) = hit {
            if let Some(s) = start {
                // The line break before the delimiter belongs to the delimiter.
                let mut e = i;
                if e > s && body[e - 1] == b'\n' {
                    e -= 1;
                    if e > s && body[e - 1] == b'\r' {
                        e -= 1;
                    }
                }
                parts.push(&body[s..e]);
            }
            start = if closing {
                None
            } else {
                Some((line_end + 1).min(body.len()))
            };
            if closing {
                break;
            }
        }
        if parts.len() >= MAX_PARTS {
            return parts;
        }
        if line_end >= body.len() {
            break;
        }
        i = line_end + 1;
    }
    if let Some(s) = start {
        if s <= body.len() {
            parts.push(&body[s..]);
        }
    }
    parts
}

impl Walk {
    fn entity(&mut self, headers: &HeaderList, body: &[u8], depth: usize, path: &str) {
        self.parts += 1;
        if self.parts > MAX_PARTS {
            self.notes.add(format!(
                "more than {} MIME parts: the rest were not read",
                MAX_PARTS
            ));
            return;
        }
        if self.decoded > MAX_DECODED_TOTAL {
            self.notes
                .add("decoded size limit reached: the rest was not read");
            return;
        }
        let ct = parse_ctype(get(headers, "content-type").unwrap_or("text/plain"));
        let cte = get(headers, "content-transfer-encoding").unwrap_or("7bit");

        if ct.main == "multipart" {
            if depth >= MAX_DEPTH {
                self.notes.add(format!(
                    "MIME nesting deeper than {}: inner parts were not read",
                    MAX_DEPTH
                ));
                return;
            }
            let Some(boundary) = ct.param("boundary").filter(|b| !b.is_empty()) else {
                self.notes.add(format!(
                    "multipart part {} has no boundary: read as one text block",
                    path
                ));
                self.leaf(
                    &CType {
                        main: "text".into(),
                        sub: "plain".into(),
                        params: ct.params.clone(),
                    },
                    headers,
                    body,
                    cte,
                    path,
                );
                return;
            };
            let boundary = boundary.to_string();
            let subs = split_multipart(body, &boundary);
            if subs.is_empty() {
                self.notes.add(format!(
                    "multipart part {} has no part between its boundaries",
                    path
                ));
            }
            for (n, sub) in subs.iter().enumerate() {
                let (hb, bd) = split_entity(sub);
                let hb = if hb.len() > MAX_HEADER_BYTES {
                    &hb[..MAX_HEADER_BYTES]
                } else {
                    hb
                };
                let (h, _, _) = parse_headers(hb);
                self.entity(&h, bd, depth + 1, &format!("{}.{}", path, n + 1));
                if self.parts > MAX_PARTS {
                    break;
                }
            }
            return;
        }

        if ct.main == "message" && (ct.sub == "rfc822" || ct.sub == "global") {
            let (bytes, cut) = decode_cte(body, cte, MAX_DECODED_TOTAL);
            self.decoded += bytes.len();
            self.attach(headers, &ct, &bytes, cut, path);
            if depth >= MAX_DEPTH {
                self.notes.add(format!(
                    "MIME nesting deeper than {}: inner parts were not read",
                    MAX_DEPTH
                ));
                return;
            }
            let (hb, bd) = split_entity(&bytes);
            let hb = if hb.len() > MAX_HEADER_BYTES {
                &hb[..MAX_HEADER_BYTES]
            } else {
                hb
            };
            let (h, _, _) = parse_headers(hb);
            self.entity(&h, bd, depth + 1, &format!("{}.m", path));
            return;
        }

        self.leaf(&ct, headers, body, cte, path);
    }

    fn leaf(&mut self, ct: &CType, headers: &HeaderList, body: &[u8], cte: &str, path: &str) {
        let disp = get(headers, "content-disposition");
        let name = file_name(ct, disp);
        let dk = disposition_kind(disp);
        let is_body = ct.main == "text"
            && (ct.sub == "plain" || ct.sub == "html")
            && dk != "attachment"
            && name.is_empty();
        let cap = if is_body {
            MAX_TEXT_PER_PART
        } else {
            MAX_DECODED_TOTAL
        };
        let (bytes, cut) = decode_cte(body, cte, cap);
        self.decoded += bytes.len();
        if !is_body {
            self.attach(headers, ct, &bytes, cut, path);
            return;
        }
        let charset = ct.param("charset").unwrap_or("").to_string();
        let (text, known) = decode_charset(&bytes, &charset);
        if !known {
            self.notes.add(format!(
                "charset '{}' is not supported: part {} was read as UTF-8 with replacement characters",
                clip(&charset, 40),
                path
            ));
        }
        if cut {
            self.notes.add(format!(
                "body part {} is larger than {} bytes: only the start was analysed",
                path, MAX_TEXT_PER_PART
            ));
        }
        let html = ct.sub == "html";
        let readable = if html {
            html_links(&text, &mut self.links);
            html_text(&text)
        } else {
            text_links(&text, &mut self.links);
            text.clone()
        };
        if html {
            // URLs written out in the text, but not the visible text of an anchor
            // (those are listed with their target already).
            let before = self.links.len();
            text_links(&readable, &mut self.links);
            let shown: Vec<String> = self
                .links
                .iter()
                .filter(|l| l.kind == "anchor")
                .map(|l| l.text.trim().to_string())
                .collect();
            let mut i = before;
            while i < self.links.len() {
                if shown.contains(&self.links[i].url) {
                    self.links.remove(i);
                } else {
                    i += 1;
                }
            }
        }
        self.bodies.push(Body {
            kind: if html { "html" } else { "text" }.into(),
            path: path.to_string(),
            content_type: ct.essence(),
            charset,
            size: bytes.len(),
            text: clip(&readable, BODY_PREVIEW),
            truncated: cut,
        });
        self.texts.push(readable);
    }

    fn attach(&mut self, headers: &HeaderList, ct: &CType, bytes: &[u8], cut: bool, path: &str) {
        let disp = get(headers, "content-disposition");
        if cut {
            self.notes.add(format!(
                "attachment {} is larger than the size limit: its hashes cover only the first {} bytes",
                path,
                bytes.len()
            ));
        }
        self.attachments.push(Attachment {
            path: path.to_string(),
            filename: file_name(ct, disp),
            content_type: ct.essence(),
            disposition: disposition_kind(disp),
            size: bytes.len(),
            sha256: sha256_hex(bytes),
            md5: md5_hex(bytes),
            truncated: cut,
        });
    }
}

// ---- authentication -----------------------------------------------------------------------

fn parse_authentication(h: &HeaderList) -> Authentication {
    static CL: OnceLock<Regex> = OnceLock::new();
    static DOM: OnceLock<Regex> = OnceLock::new();
    let clause = rx(&CL, r"(?is)^\s*([a-z0-9][a-z0-9\-]*)\s*=\s*([a-z0-9\-]+)");
    let dom = rx(
        &DOM,
        r"(?i)\b(?:header\.d|smtp\.mailfrom|header\.from|header\.i|smtp\.helo)\s*=\s*([^\s;()]+)",
    );
    let mut a = Authentication {
        note: AUTH_NOTE.to_string(),
        ..Default::default()
    };
    for v in get_all(h, "authentication-results") {
        a.has_authentication_results = true;
        let parts = split_outside(v, ';', true);
        let server = parts
            .first()
            .map(|s| {
                strip_comments(s)
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .unwrap_or_default();
        for p in parts.iter().skip(1) {
            if a.results.len() >= MAX_AUTH {
                break;
            }
            let plain = strip_comments(p);
            let Some(c) = clause.captures(&plain) else {
                continue;
            };
            let (Some(m), Some(r)) = (c.get(1), c.get(2)) else {
                continue;
            };
            let domain = dom
                .captures(&plain)
                .and_then(|d| d.get(1))
                .map(|d| d.as_str().trim_matches('"').to_string())
                .unwrap_or_default();
            a.results.push(AuthResult {
                method: m.as_str().to_ascii_lowercase(),
                result: r.as_str().to_ascii_lowercase(),
                source: "authentication-results".into(),
                server: clip(&server, 100),
                domain: clip(&domain, 100),
                detail: clip(&collapse_ws(p), 200),
            });
        }
    }
    for v in get_all(h, "received-spf") {
        if a.results.len() >= MAX_AUTH {
            break;
        }
        let plain = strip_comments(v);
        let word = plain
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if word.is_empty() || !word.chars().all(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let domain = dom
            .captures(v)
            .and_then(|d| d.get(1))
            .map(|d| d.as_str().to_string())
            .unwrap_or_default();
        a.results.push(AuthResult {
            method: "spf".into(),
            result: word,
            source: "received-spf".into(),
            server: String::new(),
            domain: clip(&domain, 100),
            detail: clip(&collapse_ws(v), 200),
        });
    }
    let first = |m: &str| -> Option<String> {
        a.results
            .iter()
            .find(|r| r.method == m && r.source == "authentication-results")
            .or_else(|| a.results.iter().find(|r| r.method == m))
            .map(|r| r.result.clone())
    };
    let dkim = if a
        .results
        .iter()
        .any(|r| r.method == "dkim" && r.result == "pass")
    {
        Some("pass".to_string())
    } else {
        first("dkim")
    };
    let (spf, dmarc) = (first("spf"), first("dmarc"));
    a.spf = spf;
    a.dkim = dkim;
    a.dmarc = dmarc;
    a
}

// ---- the Received chain -------------------------------------------------------------------

fn private_space(class: &str) -> bool {
    matches!(class, "private" | "loopback" | "link-local" | "CGNAT")
}

fn parse_received(v: &str) -> Hop {
    static F: OnceLock<Regex> = OnceLock::new();
    static B: OnceLock<Regex> = OnceLock::new();
    static BR: OnceLock<Regex> = OnceLock::new();
    static V4: OnceLock<Regex> = OnceLock::new();
    let (body, time) = match v.rfind(';') {
        Some(p) => (&v[..p], v[p + 1..].trim()),
        None => (v, ""),
    };
    let from_re = rx(&F, r"(?i)\bfrom\s+(\S+)");
    let by_re = rx(&B, r"(?i)\bby\s+(\S+)");
    let from = from_re.captures(body).and_then(|c| c.get(1));
    let by = by_re.captures(body).and_then(|c| c.get(1));
    let clause = match (from, by_re.find(body)) {
        (Some(f), Some(b)) if b.start() > f.start() => &body[f.start()..b.start()],
        (Some(f), _) => &body[f.start()..],
        _ => "",
    };
    let clause: String = clause.chars().take(400).collect();
    let mut ip = String::new();
    for c in rx(&BR, r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]").captures_iter(&clause) {
        if let Some(m) = c.get(1) {
            if m.as_str().parse::<IpAddr>().is_ok() {
                ip = m.as_str().to_string();
                break;
            }
        }
    }
    if ip.is_empty() {
        for m in rx(&V4, r"\b(?:\d{1,3}\.){3}\d{1,3}\b").find_iter(&clause) {
            if m.as_str().parse::<std::net::Ipv4Addr>().is_ok() {
                ip = m.as_str().to_string();
                break;
            }
        }
    }
    let ip_class = match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => ioc::class_v4(a).to_string(),
        Ok(IpAddr::V6(a)) => ioc::class_v6(a).to_string(),
        Err(_) => String::new(),
    };
    let time_iso = parse_date(time).map(iso);
    Hop {
        from: clip(from.map(|m| m.as_str()).unwrap_or(""), 200),
        by: clip(by.map(|m| m.as_str()).unwrap_or(""), 200),
        ip,
        ip_class,
        time: clip(time, 100),
        time_iso,
    }
}

// ---- signals ------------------------------------------------------------------------------

const EXEC_EXT: &[&str] = &[
    "exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "hta", "lnk", "iso", "img", "msi", "jar",
    "com", "pif", "wsf",
];
const MACRO_EXT: &[&str] = &["docm", "xlsm", "pptm", "dotm", "xlam"];
const HTML_EXT: &[&str] = &["html", "htm", "xhtml", "shtml"];
const ARCHIVE_EXT: &[&str] = &[
    "zip", "rar", "7z", "gz", "tar", "tgz", "bz2", "xz", "cab", "ace", "arj",
];
const DOC_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
    "csv", "odt",
];
/// A well-known service whose name a display name is often borrowed from.
struct Brand {
    /// The name looked for in the display name (lower case).
    name: &'static str,
    /// The brand's own domains, as registrable domains: a sender on one of them
    /// (or a subdomain of one) is genuine.
    domains: &'static [&'static str],
    /// The name is also an ordinary word: alone it counts only as the whole
    /// display name, or with generic words (support, security, ...), or inside
    /// one of `phrases`.
    ordinary: bool,
    phrases: &'static [&'static str],
}

const MS: &[&str] = &[
    "microsoft.com",
    "microsoftonline.com",
    "office.com",
    "office365.com",
    "outlook.com",
    "live.com",
    "sharepoint.com",
    "onedrive.com",
    "windows.com",
    "azure.com",
    "msn.com",
    "skype.com",
    "microsoft365.com",
];
const APPLE: &[&str] = &["apple.com", "icloud.com", "me.com", "mac.com", "itunes.com"];
const AMAZON: &[&str] = &[
    "amazon.com",
    "amazon.co.uk",
    "amazon.de",
    "amazon.fr",
    "amazon.it",
    "amazon.es",
    "amazon.ca",
    "amazon.in",
    "amazon.co.jp",
    "amazon.com.au",
    "amazonaws.com",
    "primevideo.com",
    "audible.com",
];
const GOOGLE: &[&str] = &[
    "google.com",
    "gmail.com",
    "googlemail.com",
    "youtube.com",
    "withgoogle.com",
    "googlegroups.com",
    "google.co.uk",
    "g.co",
    "goo.gl",
];
const META: &[&str] = &[
    "facebook.com",
    "facebookmail.com",
    "instagram.com",
    "meta.com",
    "fb.com",
];
const CHASE: &[&str] = &["chase.com", "jpmorganchase.com", "jpmorgan.com"];

const fn brand(name: &'static str, domains: &'static [&'static str]) -> Brand {
    Brand {
        name,
        domains,
        ordinary: false,
        phrases: &[],
    }
}
const fn word(
    name: &'static str,
    domains: &'static [&'static str],
    phrases: &'static [&'static str],
) -> Brand {
    Brand {
        name,
        domains,
        ordinary: true,
        phrases,
    }
}

/// Names of services a display name is often borrowed from.
const BRANDS: &[Brand] = &[
    brand(
        "paypal",
        &[
            "paypal.com",
            "paypal.me",
            "paypal.co.uk",
            "paypal.de",
            "paypal.fr",
        ],
    ),
    brand("microsoft", MS),
    brand("office365", MS),
    brand("office 365", MS),
    brand("onedrive", MS),
    brand("sharepoint", MS),
    brand("apple", APPLE),
    brand("icloud", APPLE),
    brand("amazon", AMAZON),
    brand("google", GOOGLE),
    brand("docusign", &["docusign.com", "docusign.net"]),
    brand(
        "dhl",
        &[
            "dhl.com",
            "dhl.de",
            "dhl.co.uk",
            "dhl.fr",
            "dhl.it",
            "dhl.es",
        ],
    ),
    brand("fedex", &["fedex.com"]),
    brand("netflix", &["netflix.com"]),
    brand("dropbox", &["dropbox.com", "dropboxmail.com"]),
    brand("linkedin", &["linkedin.com"]),
    brand("facebook", META),
    brand("instagram", META),
    brand("adobe", &["adobe.com", "adobesign.com", "echosign.com"]),
    brand("coinbase", &["coinbase.com"]),
    brand("binance", &["binance.com"]),
    brand("okta", &["okta.com", "oktapreview.com"]),
    brand("github", &["github.com"]),
    brand("wells fargo", &["wellsfargo.com", "wf.com"]),
    brand("bank of america", &["bankofamerica.com", "bofa.com"]),
    brand(
        "hsbc",
        &[
            "hsbc.com",
            "hsbc.co.uk",
            "hsbc.com.hk",
            "hsbc.ca",
            "hsbc.com.au",
        ],
    ),
    // Product or bank names that are also ordinary words.
    word(
        "zoom",
        &["zoom.us", "zoom.com", "zoomgov.com"],
        &["zoom video", "zoom meetings", "zoom communications"],
    ),
    word(
        "outlook",
        MS,
        &["microsoft outlook", "outlook.com", "ms outlook"],
    ),
    word("teams", MS, &["microsoft teams", "ms teams"]),
    word("office", MS, &["microsoft office", "ms office"]),
    word("word", MS, &["microsoft word", "ms word"]),
    word("excel", MS, &["microsoft excel", "ms excel"]),
    word("drive", GOOGLE, &["google drive"]),
    word("meet", GOOGLE, &["google meet"]),
    word("prime", AMAZON, &["amazon prime", "prime video"]),
    word(
        "cash",
        &["cash.app", "square.com", "squareup.com"],
        &["cash app"],
    ),
    word(
        "chase",
        CHASE,
        &["chase bank", "jpmorgan chase", "chase online"],
    ),
];

/// Words that, next to an ordinary-word brand name, make a display name read as
/// that service's own support or notification sender.
const GENERIC_NAME_WORDS: &[&str] = &[
    "support",
    "security",
    "team",
    "account",
    "service",
    "services",
    "billing",
    "helpdesk",
    "help",
    "desk",
    "alert",
    "alerts",
    "notification",
    "notifications",
    "admin",
    "department",
    "center",
];

/// The registrable domain: the last two labels, or three under a two-letter
/// country code with a generic second level (`example.co.uk`).
fn registrable(domain: &str) -> String {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = d.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return d;
    }
    let take = if labels[n - 1].len() == 2
        && matches!(
            labels[n - 2],
            "co" | "com" | "org" | "net" | "gov" | "edu" | "ac" | "ne" | "or" | "go"
        ) {
        3
    } else {
        2
    };
    labels[n - take..].join(".")
}

/// True when `phrase` occurs in `low` as whole words.
fn has_phrase(low: &str, phrase: &str) -> bool {
    let mut from = 0;
    while let Some(i) = low[from..].find(phrase) {
        let start = from + i;
        let end = start + phrase.len();
        let before = low[..start].chars().next_back();
        let after = low[end..].chars().next();
        let edge = |c: Option<char>| c.map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
        if edge(before) && edge(after) {
            return true;
        }
        from = start + 1;
        while !low.is_char_boundary(from) {
            from += 1;
        }
    }
    false
}

/// True when the display name (lower case) names this brand.
fn names_brand(b: &Brand, low: &str) -> bool {
    if !b.ordinary {
        return has_phrase(low, b.name);
    }
    if b.phrases.iter().any(|p| has_phrase(low, p)) {
        return true;
    }
    // Exactly that word, plus generic words only.
    let words: Vec<&str> = low
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    words.contains(&b.name)
        && words
            .iter()
            .all(|w| *w == b.name || GENERIC_NAME_WORDS.contains(w))
}

fn extensions(name: &str) -> Vec<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).trim();
    let mut parts: Vec<String> = base
        .split('.')
        .map(|p| p.trim().to_ascii_lowercase())
        .collect();
    if parts.len() < 2 {
        return Vec::new();
    }
    parts.remove(0);
    parts
}

fn same_org(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim_start_matches("www."), b.trim_start_matches("www."));
    a == b || a.ends_with(&format!(".{}", b)) || b.ends_with(&format!(".{}", a))
}

fn urgent_words(subject: &str) -> Vec<String> {
    static U: OnceLock<Regex> = OnceLock::new();
    let r = rx(
        &U,
        r"(?i)\b(urgent|urgently|immediate(?:ly)?|action required|final notice|final warning|last warning|last chance|suspended|suspension|account (?:locked|limited|disabled|on hold)|verify your|confirm your|expires? (?:today|soon|in)|within 24 hours|asap|overdue|past due|unusual (?:sign-in|activity)|security alert|payment (?:failed|declined))\b",
    );
    let mut out: Vec<String> = Vec::new();
    for m in r.find_iter(subject) {
        let w = m.as_str().to_ascii_lowercase();
        if !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

fn sig(id: &str, description: &str, mut evidence: Vec<String>) -> Signal {
    let mut seen = std::collections::HashSet::new();
    evidence.retain(|e| seen.insert(e.clone()));
    Signal {
        id: id.into(),
        description: description.into(),
        evidence,
    }
}

fn display_spoof(from: &[Addr]) -> Vec<String> {
    let mut ev = Vec::new();
    for a in from {
        if a.display.is_empty() {
            continue;
        }
        let real = &a.domain;
        for i in ioc::extract(&a.display) {
            let d = match i.kind {
                Kind::Email => domain_of(&i.value),
                Kind::Url => url_host(&i.value).unwrap_or_default(),
                Kind::Domain => i.value.to_ascii_lowercase(),
                _ => continue,
            };
            if !d.is_empty() && !real.is_empty() && !same_org(&d, real) {
                ev.push(format!(
                    "the display name '{}' shows {} but the sender is {}",
                    clip(&a.display, 80),
                    d,
                    a.address
                ));
            }
        }
        let low = a.display.to_ascii_lowercase();
        let own = registrable(real);
        for b in BRANDS {
            if names_brand(b, &low) && (real.is_empty() || !b.domains.contains(&own.as_str())) {
                ev.push(format!(
                    "the display name '{}' names {} but the sender domain is {}",
                    clip(&a.display, 80),
                    b.name,
                    if real.is_empty() { "unknown" } else { real }
                ));
                break;
            }
        }
    }
    ev
}

fn compute_signals(
    h: &Headers,
    auth: &Authentication,
    hidden_to: bool,
    links: &[Link],
    atts: &[Attachment],
) -> Vec<Signal> {
    let mut s: Vec<Signal> = Vec::new();
    let from_domains: Vec<&str> = h
        .from
        .iter()
        .map(|a| a.domain.as_str())
        .filter(|d| !d.is_empty())
        .collect();
    let differs =
        |d: &str| !from_domains.is_empty() && !from_domains.iter().any(|f| same_org(f, d));

    let rt: Vec<String> = h
        .reply_to
        .iter()
        .filter(|a| !a.domain.is_empty() && differs(&a.domain))
        .map(|a| {
            format!(
                "Reply-To {} differs from From {}",
                a.address,
                from_domains.join(", ")
            )
        })
        .collect();
    if !rt.is_empty() {
        s.push(sig(
            "reply-to-differs",
            "The Reply-To domain differs from the From domain: replies go elsewhere.",
            rt,
        ));
    }
    let rp = domain_of(&h.return_path);
    if !rp.is_empty() && differs(&rp) {
        s.push(sig(
            "return-path-differs",
            "The Return-Path (envelope sender) domain differs from the From domain.",
            vec![format!(
                "Return-Path {} differs from From {}",
                clip(&h.return_path, 100),
                from_domains.join(", ")
            )],
        ));
    }
    let ds = display_spoof(&h.from);
    if !ds.is_empty() {
        s.push(sig(
            "display-name-spoof",
            "The display name holds an address or domain that is not the sender's, or names a well-known service the sender domain does not belong to.",
            ds,
        ));
    }

    // "none" when the result says so, or when Authentication-Results exists
    // but holds nothing for the method.
    let none_like = |r: &Option<String>| match r.as_deref() {
        Some(v) => v == "none",
        None => auth.has_authentication_results,
    };
    let ev_of = |m: &str| -> Vec<String> {
        let v: Vec<String> = auth
            .results
            .iter()
            .filter(|r| r.method == m)
            .map(|r| r.detail.clone())
            .take(3)
            .collect();
        if v.is_empty() {
            vec![format!("no {} result recorded", m)]
        } else {
            v
        }
    };
    let failish =
        |r: &Option<String>, set: &[&str]| r.as_deref().map(|v| set.contains(&v)).unwrap_or(false);
    if failish(&auth.spf, &["fail", "softfail", "permerror"]) {
        s.push(sig(
            "spf-fail",
            "SPF failed: the sending server is not authorised for the envelope domain.",
            ev_of("spf"),
        ));
    }
    if none_like(&auth.spf) {
        s.push(sig(
            "spf-none",
            "No SPF result: the domain publishes no policy, or none was checked.",
            ev_of("spf"),
        ));
    }
    if failish(&auth.dkim, &["fail", "permerror"]) {
        s.push(sig(
            "dkim-fail",
            "DKIM failed: a signature is present and does not verify.",
            ev_of("dkim"),
        ));
    }
    if none_like(&auth.dkim) {
        s.push(sig(
            "dkim-none",
            "No DKIM signature (or no result).",
            ev_of("dkim"),
        ));
    }
    if failish(&auth.dmarc, &["fail", "permerror"]) {
        s.push(sig(
            "dmarc-fail",
            "DMARC failed: neither SPF nor DKIM aligned with the From domain.",
            ev_of("dmarc"),
        ));
    }
    if none_like(&auth.dmarc) {
        s.push(sig(
            "dmarc-none",
            "No DMARC result: the From domain publishes no policy, or none was checked.",
            ev_of("dmarc"),
        ));
    }
    if !auth.has_authentication_results {
        s.push(sig(
            "auth-missing",
            "No Authentication-Results header at all: the receiving server recorded nothing (or it was removed).",
            vec!["no Authentication-Results header".into()],
        ));
    }

    // Links.
    let mut mismatch = Vec::new();
    let mut ipurl = Vec::new();
    let mut puny = Vec::new();
    let mut plain = Vec::new();
    for l in links {
        if l.host.is_empty() {
            continue;
        }
        if l.kind == "anchor" && !l.text.is_empty() {
            let shown = ioc::extract(&l.text)
                .into_iter()
                .find_map(|i| match i.kind {
                    Kind::Url => url_host(&i.value),
                    Kind::Domain => Some(i.value.to_ascii_lowercase()),
                    _ => None,
                });
            if let Some(sh) = shown {
                if !same_org(&sh, &l.host) {
                    mismatch.push(format!(
                        "text '{}' links to {}",
                        clip(&l.text, 80),
                        clip(&l.url, 120)
                    ));
                }
            }
        }
        if l.host.parse::<IpAddr>().is_ok() {
            ipurl.push(clip(&l.url, 150));
        }
        if l.host.split('.').any(|p| p.starts_with("xn--")) {
            puny.push(clip(&l.url, 150));
        }
        if l.url.to_ascii_lowercase().starts_with("http://") {
            plain.push(clip(&l.url, 150));
        }
    }
    for a in &h.from {
        if a.domain.split('.').any(|p| p.starts_with("xn--")) {
            puny.push(format!("sender domain {}", a.domain));
        }
    }
    if !mismatch.is_empty() {
        s.push(sig(
            "link-text-mismatch",
            "A link shows one address and goes to another.",
            mismatch,
        ));
    }
    if !ipurl.is_empty() {
        s.push(sig("ip-url", "A link points at a bare IP address.", ipurl));
    }
    if !puny.is_empty() {
        s.push(sig(
            "punycode-domain",
            "A domain uses punycode (xn--): it may imitate another in look-alike characters.",
            puny,
        ));
    }
    if !plain.is_empty() {
        s.push(sig("non-https-link", "A link uses plain http.", plain));
    }

    // Attachments.
    let (mut exec, mut dbl, mut mac, mut htm, mut arc) = (vec![], vec![], vec![], vec![], vec![]);
    for a in atts {
        let exts = extensions(&a.filename);
        let Some(last) = exts.last() else {
            if a.content_type == "text/html" {
                htm.push(format!("{} ({})", "unnamed", a.content_type));
            }
            continue;
        };
        let name = clip(&a.filename, 100);
        if EXEC_EXT.contains(&last.as_str()) {
            exec.push(name.clone());
        }
        if MACRO_EXT.contains(&last.as_str()) {
            mac.push(name.clone());
        }
        if HTML_EXT.contains(&last.as_str()) || a.content_type == "text/html" {
            htm.push(name.clone());
        }
        if ARCHIVE_EXT.contains(&last.as_str()) {
            arc.push(name.clone());
        }
        let risky = EXEC_EXT.contains(&last.as_str())
            || MACRO_EXT.contains(&last.as_str())
            || HTML_EXT.contains(&last.as_str())
            || ARCHIVE_EXT.contains(&last.as_str());
        if exts.len() >= 2 && risky && DOC_EXT.contains(&exts[exts.len() - 2].as_str()) {
            dbl.push(name);
        }
    }
    if !exec.is_empty() {
        s.push(sig(
            "executable-attachment",
            "An attachment is an executable or script type.",
            exec,
        ));
    }
    if !dbl.is_empty() {
        s.push(sig(
            "double-extension",
            "An attachment name hides its real type behind a document extension.",
            dbl,
        ));
    }
    if !mac.is_empty() {
        s.push(sig(
            "macro-attachment",
            "An attachment is a macro-enabled Office document.",
            mac,
        ));
    }
    if !htm.is_empty() {
        s.push(sig(
            "html-attachment",
            "An attachment is an HTML file (a common credential-harvesting form).",
            htm,
        ));
    }
    if !arc.is_empty() {
        s.push(sig(
            "archive-attachment",
            "An attachment is an archive: its contents were not opened.",
            arc,
        ));
    }

    let uw = urgent_words(&h.subject);
    if !uw.is_empty() {
        s.push(sig(
            "urgent-subject",
            "The subject uses urgency or threat wording.",
            uw,
        ));
    }
    if hidden_to {
        s.push(sig(
            "many-recipients-hidden",
            "No visible To recipients (or undisclosed-recipients): sent to a hidden list.",
            vec![if h.to.is_empty() {
                "no To header".to_string()
            } else {
                "undisclosed-recipients".to_string()
            }],
        ));
    }
    s
}

// ---- analyze ------------------------------------------------------------------------------

/// Analyse the bytes of one saved message. Never panics, never fetches or
/// executes anything; everything it could not read is listed in `notes`.
pub fn analyze(bytes: &[u8]) -> EmailReport {
    let mut notes = Notes::default();
    let data = if bytes.len() > MAX_INPUT {
        notes.add(format!(
            "input larger than {} bytes: only the start was read",
            MAX_INPUT
        ));
        &bytes[..MAX_INPUT]
    } else {
        bytes
    };
    let (hb, body) = split_entity(data);
    let hb = if hb.len() > MAX_HEADER_BYTES {
        notes.add(format!(
            "header block larger than {} bytes: cut",
            MAX_HEADER_BYTES
        ));
        &hb[..MAX_HEADER_BYTES]
    } else {
        hb
    };
    let (hl, malformed, capped) = parse_headers(hb);
    if capped {
        notes.add(format!(
            "more than {} headers: the rest were not read",
            MAX_HEADERS
        ));
    }
    if malformed > 0 {
        notes.add(format!("{} header line(s) could not be read", malformed));
    }
    if hl.is_empty() {
        notes.add("no RFC 5322 header found: this does not look like an e-mail message");
    }
    for n in [
        "from",
        "subject",
        "date",
        "message-id",
        "return-path",
        "reply-to",
    ] {
        if get_all(&hl, n).count() > 1 {
            notes.add(format!(
                "more than one {} header (a forged or damaged message)",
                n
            ));
        }
    }

    // Headers.
    let (from, _) = parse_addrs(get(&hl, "from").unwrap_or(""));
    let (reply_to, _) = parse_addrs(get(&hl, "reply-to").unwrap_or(""));
    let (to, to_hidden) = parse_addrs(&get_all(&hl, "to").collect::<Vec<_>>().join(", "));
    let (cc, _) = parse_addrs(&get_all(&hl, "cc").collect::<Vec<_>>().join(", "));
    let date = get(&hl, "date").unwrap_or("").to_string();
    let headers = Headers {
        from,
        reply_to,
        return_path: decode_words(get(&hl, "return-path").unwrap_or(""))
            .trim()
            .to_string(),
        to,
        cc,
        subject: decode_words(get(&hl, "subject").unwrap_or("")),
        date_iso: parse_date(&date).map(iso),
        date: clip(&date, 100),
        message_id: clip(get(&hl, "message-id").unwrap_or("").trim(), 300),
        count: hl.len(),
    };
    let hidden_to =
        !hl.is_empty() && (to_hidden || (headers.to.is_empty() && get(&hl, "to").is_none()));

    let authentication = parse_authentication(&hl);

    // Received, oldest first.
    let mut received: Vec<Hop> = get_all(&hl, "received")
        .take(MAX_RECEIVED)
        .map(parse_received)
        .collect();
    if get_all(&hl, "received").count() > MAX_RECEIVED {
        notes.add(format!(
            "more than {} Received headers: the oldest were not read",
            MAX_RECEIVED
        ));
    }
    received.reverse();
    let first_external_hop = received
        .iter()
        .position(|r| !r.ip.is_empty() && !private_space(&r.ip_class));

    // Body and attachments.
    let mut w = Walk {
        parts: 0,
        decoded: 0,
        notes,
        bodies: Vec::new(),
        texts: Vec::new(),
        links: Vec::new(),
        attachments: Vec::new(),
    };
    if !hl.is_empty() {
        w.entity(&hl, body, 0, "1");
    }

    // Indicators from the addresses, the subject, the readable text, the
    // link targets, the hops and the attachment hashes (never raw HTML).
    let mut corpus = String::new();
    let push = |s: &str, corpus: &mut String| {
        if corpus.len() < MAX_CORPUS {
            corpus.push_str(s);
            corpus.push('\n');
        }
    };
    for a in headers
        .from
        .iter()
        .chain(&headers.reply_to)
        .chain(&headers.to)
        .chain(&headers.cc)
    {
        push(&a.address, &mut corpus);
    }
    push(&headers.return_path, &mut corpus);
    push(&headers.subject, &mut corpus);
    for r in &received {
        push(&r.from, &mut corpus);
        push(&r.ip, &mut corpus);
    }
    for t in &w.texts {
        push(t, &mut corpus);
    }
    for l in &w.links {
        push(&l.url, &mut corpus);
    }
    for a in &w.attachments {
        push(&a.sha256, &mut corpus);
        push(&a.md5, &mut corpus);
    }
    let indicators: Vec<EmailIndicator> = ioc::extract(&corpus)
        .into_iter()
        .map(|i| EmailIndicator {
            kind: i.kind.as_str().to_string(),
            value: i.value,
            count: i.count,
            note: i.note,
        })
        .collect();

    let signals = compute_signals(
        &headers,
        &authentication,
        hidden_to,
        &w.links,
        &w.attachments,
    );
    EmailReport {
        file: None,
        size: data.len(),
        sha256: sha256_hex(data),
        headers,
        authentication,
        received,
        first_external_hop,
        bodies: w.bodies,
        links: w.links,
        attachments: w.attachments,
        indicators,
        signals,
        notes: w.notes.0,
    }
}

// ---- text output --------------------------------------------------------------------------

/// A field for a terminal: control sequences removed, links defanged.
pub(crate) fn safe(s: &str) -> String {
    static U: OnceLock<Regex> = OnceLock::new();
    let t = crate::deck::siem::one_line(s);
    rx(&U, r"(?i)\bhttps?://\S+")
        .replace_all(&t, |c: &regex::Captures| ioc::defang(Kind::Url, &c[0]))
        .into_owned()
}

fn addr_line(a: &Addr) -> String {
    if a.display.is_empty() {
        safe(&a.address)
    } else {
        format!("{} <{}>", safe(&a.display), safe(&a.address))
    }
}

fn addr_list(v: &[Addr]) -> String {
    if v.is_empty() {
        "(none)".into()
    } else {
        v.iter().map(addr_line).collect::<Vec<_>>().join(", ")
    }
}

/// The report for a person. Every printed field has terminal control
/// sequences removed and URLs defanged (hxxp, [.]); `--json` keeps the originals.
pub fn render_text(r: &EmailReport) -> String {
    let mut o = String::new();
    let h = &r.headers;
    if let Some(f) = &r.file {
        o.push_str(&format!("File:        {}\n", safe(f)));
    }
    o.push_str(&format!(
        "Size:        {} bytes, SHA-256 {}\n",
        r.size, r.sha256
    ));
    o.push_str(&format!("From:        {}\n", addr_list(&h.from)));
    o.push_str(&format!("Reply-To:    {}\n", addr_list(&h.reply_to)));
    o.push_str(&format!(
        "Return-Path: {}\n",
        if h.return_path.is_empty() {
            "(none)".to_string()
        } else {
            safe(&h.return_path)
        }
    ));
    o.push_str(&format!("To:          {}\n", addr_list(&h.to)));
    if !h.cc.is_empty() {
        o.push_str(&format!("Cc:          {}\n", addr_list(&h.cc)));
    }
    o.push_str(&format!("Subject:     {}\n", safe(&h.subject)));
    o.push_str(&format!(
        "Date:        {}{}\n",
        safe(&h.date),
        h.date_iso
            .as_ref()
            .map(|d| format!("  ({})", d))
            .unwrap_or_default()
    ));
    o.push_str(&format!("Message-ID:  {}\n", safe(&h.message_id)));

    let a = &r.authentication;
    o.push_str("\nAuthentication (as recorded by the receiving server)\n");
    o.push_str(&format!("  note: {}\n", AUTH_NOTE));
    o.push_str(&format!(
        "  spf: {}   dkim: {}   dmarc: {}\n",
        a.spf.as_deref().unwrap_or("not recorded"),
        a.dkim.as_deref().unwrap_or("not recorded"),
        a.dmarc.as_deref().unwrap_or("not recorded")
    ));
    for x in &a.results {
        o.push_str(&format!(
            "  - {} {} ({}{}{})\n",
            safe(&x.method),
            safe(&x.result),
            safe(&x.source),
            if x.server.is_empty() {
                String::new()
            } else {
                format!(", by {}", safe(&x.server))
            },
            if x.domain.is_empty() {
                String::new()
            } else {
                format!(", domain {}", safe(&x.domain))
            }
        ));
    }

    o.push_str(&format!(
        "\nReceived chain, oldest first ({})\n",
        r.received.len()
    ));
    for (i, x) in r.received.iter().enumerate() {
        o.push_str(&format!(
            "  {}{}. from {} by {}  ip {}{}  {}\n",
            if r.first_external_hop == Some(i) {
                "*"
            } else {
                " "
            },
            i + 1,
            safe(&x.from),
            safe(&x.by),
            if x.ip.is_empty() {
                "-".to_string()
            } else {
                safe(&x.ip)
            },
            if x.ip_class.is_empty() {
                String::new()
            } else {
                format!(" ({})", x.ip_class)
            },
            x.time_iso.clone().unwrap_or_else(|| safe(&x.time))
        ));
    }
    if r.first_external_hop.is_some() {
        o.push_str("  * the first hop outside private address space\n");
    }

    o.push_str(&format!("\nBody parts ({})\n", r.bodies.len()));
    for b in &r.bodies {
        o.push_str(&format!(
            "  - {} {} {} bytes{}\n",
            safe(&b.path),
            safe(&b.content_type),
            b.size,
            if b.charset.is_empty() {
                String::new()
            } else {
                format!(", charset {}", safe(&b.charset))
            }
        ));
        for line in b.text.lines().take(6) {
            o.push_str(&format!("      {}\n", clip(&safe(line), 140)));
        }
    }

    o.push_str(&format!("\nLinks ({}, defanged)\n", r.links.len()));
    for l in &r.links {
        if l.text.is_empty() {
            o.push_str(&format!("  - [{}] {}\n", l.kind, safe(&l.url)));
        } else {
            o.push_str(&format!(
                "  - [{}] '{}' -> {}\n",
                l.kind,
                clip(&safe(&l.text), 80),
                safe(&l.url)
            ));
        }
    }

    o.push_str(&format!("\nAttachments ({})\n", r.attachments.len()));
    for x in &r.attachments {
        o.push_str(&format!(
            "  - {} ({}, {} bytes){}\n      sha256 {}\n      md5    {}\n",
            if x.filename.is_empty() {
                "(no name)".to_string()
            } else {
                safe(&x.filename)
            },
            safe(&x.content_type),
            x.size,
            if x.truncated { " TRUNCATED" } else { "" },
            x.sha256,
            x.md5
        ));
    }

    o.push_str(&format!(
        "\nIndicators ({}, defanged)\n",
        r.indicators.len()
    ));
    for i in &r.indicators {
        let v = match Kind::parse(&i.kind) {
            Some(k) => ioc::defang(k, &crate::deck::siem::one_line(&i.value)),
            None => safe(&i.value),
        };
        o.push_str(&format!(
            "  {:<7} {}{}{}\n",
            i.kind,
            v,
            if i.count > 1 {
                format!("  x{}", i.count)
            } else {
                String::new()
            },
            if i.note.is_empty() {
                String::new()
            } else {
                format!("  [{}]", safe(&i.note))
            }
        ));
    }

    o.push_str(&format!(
        "\nSignals ({}) - no verdict: the triage decides\n",
        r.signals.len()
    ));
    if r.signals.is_empty() {
        o.push_str("  none\n");
    }
    for s in &r.signals {
        o.push_str(&format!("  {}: {}\n", s.id, s.description));
        for e in &s.evidence {
            o.push_str(&format!("      - {}\n", clip(&safe(e), 200)));
        }
    }
    if !r.notes.is_empty() {
        o.push_str("\nNotes\n");
        for n in &r.notes {
            o.push_str(&format!("  - {}\n", safe(n)));
        }
    }
    o
}

// ---- tests --------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(r: &EmailReport) -> Vec<&str> {
        r.signals.iter().map(|s| s.id.as_str()).collect()
    }

    fn has(r: &EmailReport, id: &str) -> bool {
        r.signals.iter().any(|s| s.id == id)
    }

    const PHISH: &str = "Received: from mail.attacker.test (mail.attacker.test [203.0.113.55])\r\n\tby mx.example.com with ESMTP; Mon, 12 Oct 2026 08:14:09 +0000\r\n\
Received: from [10.0.0.5] (unknown [10.0.0.5]) by mail.attacker.test; Mon, 12 Oct 2026 08:14:05 +0000\r\n\
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=billing@pay-secure.test; dkim=none; dmarc=fail header.from=pay-secure.test\r\n\
From: \"PayPal Billing\" <billing@pay-secure.test>\r\n\
Reply-To: support@collect.example.net\r\n\
Return-Path: <bounce@mailer.example.org>\r\n\
To: victim@example.com\r\n\
Subject: URGENT: your account is suspended\r\n\
Date: Mon, 12 Oct 2026 08:14:00 +0000\r\n\
Message-ID: <abc@pay-secure.test>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"outer\"\r\n\
\r\n\
--outer\r\n\
Content-Type: text/html; charset=utf-8\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\
\r\n\
<p>Please <a href=3D\"http://192.0.2.9/login\">https://www.example.com/account</a> now</p>\r\n\
--outer\r\n\
Content-Type: text/html; name=\"invoice.pdf.html\"\r\n\
Content-Disposition: attachment; filename=\"invoice.pdf.html\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
PGh0bWw+PC9odG1sPg==\r\n\
--outer--\r\n";

    const CLEAN: &str = "Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=news@example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org\r\n\
From: News <news@example.org>\r\n\
To: reader@example.com\r\n\
Subject: Monthly notes\r\n\
Date: Tue, 13 Oct 2026 09:00:00 +0000\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<a href=\"https://www.example.org/post\">https://www.example.org/post</a>\r\n";

    #[test]
    fn md5_and_sha_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn phishing_sample_sets_its_signals() {
        let r = analyze(PHISH.as_bytes());
        let got = ids(&r);
        for want in [
            "reply-to-differs",
            "return-path-differs",
            "display-name-spoof",
            "spf-fail",
            "dkim-none",
            "dmarc-fail",
            "link-text-mismatch",
            "ip-url",
            "non-https-link",
            "html-attachment",
            "double-extension",
            "urgent-subject",
        ] {
            assert!(got.contains(&want), "missing {} in {:?}", want, got);
        }
        assert!(!has(&r, "auth-missing"));
        assert!(!has(&r, "many-recipients-hidden"));
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].filename, "invoice.pdf.html");
        assert_eq!(r.attachments[0].size, 13);
        assert_eq!(r.attachments[0].sha256, sha256_hex(b"<html></html>"));
        assert_eq!(r.attachments[0].md5, md5_hex(b"<html></html>"));
        // Oldest first, first external hop is the one with the public-looking address.
        assert_eq!(r.received.len(), 2);
        assert_eq!(r.received[0].ip, "10.0.0.5");
        assert_eq!(r.first_external_hop, Some(1));
        assert_eq!(r.received[1].ip, "203.0.113.55");
        assert!(r
            .indicators
            .iter()
            .any(|i| i.kind == "ip" && i.value == "192.0.2.9"));
    }

    #[test]
    fn clean_sample_has_no_signals() {
        let r = analyze(CLEAN.as_bytes());
        assert!(r.signals.is_empty(), "{:?}", ids(&r));
        assert_eq!(r.authentication.spf.as_deref(), Some("pass"));
        assert_eq!(r.authentication.dkim.as_deref(), Some("pass"));
        assert_eq!(r.authentication.dmarc.as_deref(), Some("pass"));
        assert_eq!(r.links.len(), 1);
    }

    #[test]
    fn each_remaining_signal() {
        let r =
            analyze(b"From: a@example.com\nTo: undisclosed-recipients:;\nSubject: hi\n\nbody\n");
        assert!(has(&r, "many-recipients-hidden"));
        assert!(has(&r, "auth-missing"));
        assert!(!has(&r, "dkim-none"), "no AR at all: only auth-missing");

        let r = analyze(b"From: a@example.com\nSubject: hi\n\nbody\n");
        assert!(has(&r, "many-recipients-hidden"), "no To header");

        let r = analyze(
            b"Authentication-Results: mx; spf=softfail; dkim=fail; dmarc=none\nFrom: a@example.com\nTo: b@example.com\n\nx\n",
        );
        assert!(has(&r, "spf-fail") && has(&r, "dkim-fail") && has(&r, "dmarc-none"));

        let r = analyze(b"Authentication-Results: mx; dkim=pass header.d=example.com\nFrom: a@example.com\nTo: b@example.com\n\nx\n");
        assert!(has(&r, "spf-none"), "AR present without an spf result");

        let r = analyze(
            b"Received-SPF: pass (mx: ok) client-ip=192.0.2.1\nFrom: a@example.com\nTo: b@example.com\n\nx\n",
        );
        assert_eq!(r.authentication.spf.as_deref(), Some("pass"));
        assert!(has(&r, "auth-missing"));

        let r = analyze(
            b"From: \"billing@bank.example.net\" <x@example.com>\nTo: b@example.com\n\nvisit http://xn--pple-43d.example.org/ and <a href=\"https://www.example.com\">www.example.net</a>\n",
        );
        assert!(has(&r, "display-name-spoof"));
        assert!(has(&r, "punycode-domain"));
        assert!(has(&r, "non-https-link"));

        let r = analyze(b"From: a@example.com\nTo: b@example.com\nReturn-Path: <>\n\nx\n");
        assert!(!has(&r, "return-path-differs"));
    }

    fn spoofs(from: &str) -> bool {
        let m = format!("From: {from}\nTo: b@example.com\nSubject: hi\n\nx\n");
        has(&analyze(m.as_bytes()), "display-name-spoof")
    }

    #[test]
    fn brand_names_fire_only_off_the_brands_own_domains() {
        // genuine senders and ordinary words
        assert!(!spoofs("Microsoft Outlook <no-reply@microsoft.com>"));
        assert!(!spoofs("Apple iCloud <noreply@email.apple.com>"));
        assert!(!spoofs(
            "Economic Outlook Weekly <news@econ-weekly.example>"
        ));
        assert!(!spoofs("Amazon <order@amazon.co.uk>"));
        assert!(!spoofs("PayPal <service@paypal.com>"));
        assert!(!spoofs("Google Drive <drive-shares@docs.google.com>"));
        assert!(!spoofs("Chase Bank <alerts@chase.com>"));
        assert!(!spoofs("Please chase the invoice <a@corp.example>"));
        assert!(!spoofs("Office Hours Weekly <a@corp.example>"));
        assert!(!spoofs("Cash Flow Report <a@corp.example>"));
        assert!(!spoofs("Word of the Day <a@corp.example>"));
        assert!(!spoofs("Prime Numbers Club <a@corp.example>"));
        assert!(!spoofs("Team Meet Notes <a@corp.example>"));
        // spoofs
        assert!(spoofs(
            "Microsoft Outlook <security@outlook-verify.example>"
        ));
        assert!(spoofs("PayPal Support <help@paypa1-secure.example>"));
        assert!(spoofs("Apple <id@apple.com.account-verify.example>"));
        assert!(spoofs("Google Drive <share@drive-share.example>"));
        assert!(spoofs("Outlook Support <a@corp.example>"));
        assert!(spoofs("Teams <a@corp.example>"));
        assert!(spoofs("Chase <a@corp.example>"));
        assert!(spoofs("Chase Bank <a@chase-secure.example>"));
        assert!(spoofs("Cash App <a@corp.example>"));
        assert!(spoofs("Amazon Prime <a@amazon.example>"));
        // a lookalike registrable domain is not the brand's domain
        assert!(spoofs("Microsoft <a@notmicrosoft.com>"));
        assert!(spoofs("Microsoft <a@microsoft.com.evil.example>"));
        // the address-in-the-display-name half is unchanged
        assert!(spoofs("\"billing@bank.example.net\" <x@example.com>"));
        assert!(!spoofs("\"billing@example.com\" <x@example.com>"));
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable("email.apple.com"), "apple.com");
        assert_eq!(registrable("apple.com"), "apple.com");
        assert_eq!(registrable("shop.amazon.co.uk"), "amazon.co.uk");
        assert_eq!(registrable("a.b.example.org."), "example.org");
        assert_eq!(registrable("localhost"), "localhost");
    }

    fn attachment_msg(name: &str, ctype: &str) -> String {
        format!(
            "From: a@example.com\nTo: b@example.com\nContent-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nhi\n--B\nContent-Type: {}; name=\"{}\"\nContent-Disposition: attachment; filename=\"{}\"\nContent-Transfer-Encoding: base64\n\nAAEC\n--B--\n",
            ctype, name, name
        )
    }

    #[test]
    fn attachment_signals() {
        let r = analyze(attachment_msg("setup.exe", "application/octet-stream").as_bytes());
        assert!(has(&r, "executable-attachment") && !has(&r, "double-extension"));
        assert_eq!(r.attachments[0].size, 3);

        let r = analyze(attachment_msg("scan.pdf.exe", "application/octet-stream").as_bytes());
        assert!(has(&r, "executable-attachment") && has(&r, "double-extension"));

        let r = analyze(
            attachment_msg(
                "budget.xlsm",
                "application/vnd.ms-excel.sheet.macroEnabled.12",
            )
            .as_bytes(),
        );
        assert!(has(&r, "macro-attachment"));

        let r = analyze(attachment_msg("login.html", "text/html").as_bytes());
        assert!(has(&r, "html-attachment"));

        let r = analyze(attachment_msg("files.zip", "application/zip").as_bytes());
        assert!(has(&r, "archive-attachment"));

        let r = analyze(attachment_msg("report.pdf", "application/pdf").as_bytes());
        assert!(!has(&r, "executable-attachment") && !has(&r, "archive-attachment"));
    }

    #[test]
    fn encoded_words_decode() {
        assert_eq!(decode_words("=?UTF-8?B?SGVsbG8gd29ybGQ=?="), "Hello world");
        assert_eq!(decode_words("=?utf-8?Q?caf=C3=A9_menu?="), "caf\u{e9} menu");
        assert_eq!(decode_words("=?utf-8?Q?a?= =?utf-8?Q?b?= tail"), "ab tail");
        assert_eq!(decode_words("=?ISO-8859-1?Q?Andr=E9?="), "Andr\u{e9}");
        assert_eq!(decode_words("plain =?bad"), "plain =?bad");
        let r = analyze(
            b"From: =?UTF-8?Q?J=C3=BCrgen_Example?= <j@example.com>\nSubject: =?UTF-8?B?VXJnZW50IGFjdGlvbiByZXF1aXJlZA==?=\nTo: b@example.com\n\nx\n",
        );
        assert_eq!(r.headers.from[0].display, "J\u{fc}rgen Example");
        assert_eq!(r.headers.subject, "Urgent action required");
        assert!(has(&r, "urgent-subject"));
    }

    #[test]
    fn nested_multipart_and_bodies() {
        let m = "From: a@example.com\nTo: b@example.com\nContent-Type: multipart/mixed; boundary=\"o\"\n\n--o\nContent-Type: multipart/alternative; boundary=\"i\"\n\n--i\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\naHR0cHM6Ly9zaG9wLmV4YW1wbGUuY29tL3Rlc3Q=\n--i\nContent-Type: text/html; charset=iso-8859-1\nContent-Transfer-Encoding: quoted-printable\n\n<p>caf=E9 <a href=3D\"https://shop.example.com/\">shop.example.com</a></p>\n--i--\n--o\nContent-Type: application/pdf; name=\"a.pdf\"\nContent-Transfer-Encoding: base64\n\nJVBERg==\n--o--\n";
        let r = analyze(m.as_bytes());
        assert_eq!(r.bodies.len(), 2);
        assert_eq!(r.bodies[0].text, "https://shop.example.com/test");
        assert!(r.bodies[1].text.contains("caf\u{e9}"));
        assert_eq!(r.bodies[1].path, "1.1.2");
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].size, 4);
        assert!(r
            .links
            .iter()
            .any(|l| l.kind == "anchor" && l.url == "https://shop.example.com/"));
        assert!(!has(&r, "link-text-mismatch"));
    }

    #[test]
    fn attached_message_is_walked() {
        let m = "From: a@example.com\nTo: b@example.com\nContent-Type: multipart/mixed; boundary=o\n\n--o\nContent-Type: message/rfc822\n\nFrom: x@example.net\nSubject: inner\nContent-Type: text/plain\n\nsee http://198.51.100.7/a\n--o--\n";
        let r = analyze(m.as_bytes());
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].content_type, "message/rfc822");
        assert!(has(&r, "ip-url"));
    }

    #[test]
    fn link_text_mismatch_rules() {
        let mk = |text: &str, href: &str| {
            analyze(
                format!(
                    "From: a@example.com\nTo: b@example.com\nContent-Type: text/html\n\n<a href=\"{}\">{}</a>\n",
                    href, text
                )
                .as_bytes(),
            )
        };
        assert!(has(
            &mk("www.example.com", "https://evil.example.net/x"),
            "link-text-mismatch"
        ));
        assert!(has(
            &mk("https://example.com/pay", "https://example.com.evil.test/"),
            "link-text-mismatch"
        ));
        assert!(!has(
            &mk("example.com", "https://click.example.com/x"),
            "link-text-mismatch"
        ));
        assert!(!has(
            &mk("Click here", "https://evil.example.net/"),
            "link-text-mismatch"
        ));
        assert!(has(
            &mk("example.com", "http://203.0.113.4/"),
            "link-text-mismatch"
        ));
    }

    #[test]
    fn hostile_input_does_not_panic() {
        // Deep nesting.
        let mut m =
            String::from("From: a@example.com\nContent-Type: multipart/mixed; boundary=b0\n\n");
        for i in 0..200 {
            m.push_str(&format!(
                "--b{}\nContent-Type: multipart/mixed; boundary=b{}\n\n",
                i,
                i + 1
            ));
        }
        let r = analyze(m.as_bytes());
        assert!(r.notes.iter().any(|n| n.contains("nesting")));
        // Many parts.
        let mut m =
            String::from("From: a@example.com\nContent-Type: multipart/mixed; boundary=b\n\n");
        for _ in 0..2000 {
            m.push_str("--b\nContent-Type: text/plain\n\nx\n");
        }
        let r = analyze(m.as_bytes());
        assert!(r.bodies.len() + r.attachments.len() <= MAX_PARTS);
        // Huge header.
        let mut m = String::from("Subject: ");
        m.push_str(&"a".repeat(1_000_000));
        m.push_str("\n\nbody");
        let r = analyze(m.as_bytes());
        assert!(r.notes.iter().any(|n| n.contains("header block")));
        // Many headers.
        let m: String = (0..5000)
            .map(|i| format!("X-{}: v\n", i))
            .collect::<String>()
            + "\nb";
        let r = analyze(m.as_bytes());
        assert!(r.headers.count <= MAX_HEADERS);
        // Garbage, binary, empty, no boundary, bad base64, unknown charset.
        for bytes in [
            &b""[..],
            &b"\n\n\n"[..],
            &[0u8, 255, 254, 13, 10, 58, 58][..],
            &b"::::\n: x\n\n"[..],
            &b"From: =?\nTo: <<<>>>, ,, \"\nSubject: =?utf-8?B?!!!!?=\n\n"[..],
            &b"Content-Type: multipart/mixed\n\n--x\nfoo"[..],
            &b"Content-Type: multipart/mixed; boundary=\"\"\n\n--\n--"[..],
            &b"Content-Type: text/plain; charset=klingon\nContent-Transfer-Encoding: base64\n\n@@@@====\n"[..],
            &b"Content-Type: text/html; charset=utf-16\n\n\xff\xfe<\0a\0"[..],
            &b"Date: 99 Foo 99999 99:99:99 +9999\nReceived: from ; ;;;\nAuthentication-Results: ;;;=;\n\n"[..],
        ] {
            let _ = analyze(bytes);
            let _ = render_text(&analyze(bytes));
        }
        let r = analyze(b"Content-Type: multipart/mixed\n\n--x\nfoo");
        assert!(r.notes.iter().any(|n| n.contains("no boundary")));
        let r = analyze(b"Content-Type: text/plain; charset=klingon\n\nabc\n");
        assert!(r.notes.iter().any(|n| n.contains("klingon")));
        assert_eq!(r.bodies[0].text.trim(), "abc");
        let r = analyze(b"hello, this is not mail");
        assert!(r.notes.iter().any(|n| n.contains("does not look like")));
    }

    #[test]
    fn base64_and_qp_are_lenient() {
        assert_eq!(base64_decode(b"SGVs\nbG8=", 100).0, b"Hello");
        assert_eq!(base64_decode(b"SGVsbG8", 100).0, b"Hello");
        assert_eq!(base64_decode(b"!!SGVs$$bG8=trailing", 100).0, b"Hello");
        assert_eq!(base64_decode(b"SGVsbG8=", 2), (b"He".to_vec(), true));
        assert_eq!(qp_decode(b"a=3Db=\r\nc=ZZ", false, 100).0, b"a=bc=ZZ");
        assert_eq!(qp_decode(b"a_b", true, 100).0, b"a b");
    }

    #[test]
    fn dates_and_params() {
        assert_eq!(parse_date("Thu, 01 Jan 1970 00:00:10 +0000"), Some(10));
        assert_eq!(parse_date("1 Jan 1970 01:00:00 +0100"), Some(0));
        assert_eq!(parse_date("not a date"), None);
        let p = parse_params(r#"name*0*=utf-8''caf%C3%A9; name*1=".pdf"; x="a;b""#);
        assert_eq!(p[0], ("name".to_string(), "caf\u{e9}.pdf".to_string()));
        assert_eq!(p[1], ("x".to_string(), "a;b".to_string()));
    }

    #[test]
    fn text_output_is_safe() {
        let m = "From: \"\x1b[31mEvil\x1b[0m\" <a@example.com>\nSubject: go to http://bad.example.net/x\x07\nTo: b@example.com\n\nx\n";
        let r = analyze(m.as_bytes());
        let t = render_text(&r);
        assert!(!t.contains('\x1b') && !t.contains('\x07'));
        assert!(t.contains("hxxp://bad[.]example[.]net/x"));
        assert!(!t.contains("http://bad.example.net"));
        // JSON keeps the original.
        let j = serde_json::to_string(&r).unwrap_or_default();
        assert!(j.contains("http://bad.example.net/x"));
    }

    #[test]
    fn json_shape_is_stable() {
        let r = analyze(CLEAN.as_bytes());
        let v = serde_json::to_value(&r).unwrap_or_default();
        for k in [
            "file",
            "size",
            "sha256",
            "headers",
            "authentication",
            "received",
            "first_external_hop",
            "bodies",
            "links",
            "attachments",
            "indicators",
            "signals",
            "notes",
        ] {
            assert!(v.get(k).is_some(), "missing key {}", k);
        }
    }
}
