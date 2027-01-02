//! Tracker connectors: Jira, GitHub Issues, ClickUp, Linear, a custom one, and
//! any MCP server.
//!
//! A connector lists open items matching a filter, comments on one, moves one
//! to a named state, creates tickets (for findings a team should fix) and
//! says whether a ticket is done. A `custom` connector only creates tickets:
//! it posts JSON, shaped by a template, to any address (ServiceNow, a chat
//! webhook, an in-house tool). An `mcp` connector creates them too, by calling
//! a tool of an MCP server from MCP & tools. Requests go through the system `curl` (Linux, macOS
//! and Windows 10+ ship it), so indra carries no TLS stack of its own; the
//! request, credentials included, is passed on curl's stdin as a config file,
//! never as arguments other processes could read.

use crate::deck::config::ConnectorCfg;
use crate::deck::integrations::{Client, McpServer};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;

pub type Result<T> = std::result::Result<T, String>;

pub const KINDS: [&str; 6] = ["jira", "github", "clickup", "linear", "custom", "mcp"];

/// It only creates tickets: nothing to import, to search or to ask later.
pub fn one_way(kind: &str) -> bool {
    matches!(kind, "custom" | "mcp")
}

/// The most items one import reads, across pages.
pub const MAX_ITEMS: usize = 500;

/// An item in a tracker.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Remote {
    pub key: String,
    pub title: String,
    pub body: String,
    pub url: String,
    pub state: String,
}

/// A connector with its secrets resolved.
pub struct Tracker<'a> {
    pub cfg: &'a ConnectorCfg,
    pub token: String,
    /// The custom headers, their `secret:` references replaced.
    pub headers: BTreeMap<String, String>,
    /// The server of an MCP connector, and the session with it while several
    /// tickets are created.
    pub server: Option<McpServer>,
    pub session: tokio::sync::Mutex<Option<Client>>,
}

/// A ticket to create. `body` is Markdown and never holds evidence, payloads
/// or steps to exploit (see `publish::record`).
#[derive(Debug, Clone, Default)]
pub struct NewTicket {
    pub title: String,
    pub body: String,
    /// critical | high | medium | low | info
    pub severity: String,
    pub labels: Vec<String>,
    /// The finding's 12-hex fingerprint: how a second ticket is avoided.
    pub fingerprint: String,
    /// More values a custom connector's template can name.
    pub fields: BTreeMap<String, String>,
}

/// Names a custom connector's template can use, besides `NewTicket::fields`.
const TEMPLATE: [&str; 13] = [
    "title",
    "body",
    "severity",
    "priority",
    "fingerprint",
    "labels",
    "project",
    "team",
    "finding",
    "file",
    "line",
    "class",
    "run",
];

/// The `{names}` in a template's string that it does not know.
fn unknown_names(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(t) => {
            for part in t.split('{').skip(1) {
                if let Some((n, _)) = part.split_once('}') {
                    let word = !n.is_empty() && n.chars().all(|c| c.is_ascii_lowercase());
                    if word && !TEMPLATE.contains(&n) {
                        out.push(n.to_string());
                    }
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| unknown_names(x, out)),
        Value::Object(o) => o.values().for_each(|x| unknown_names(x, out)),
        _ => {}
    }
}

/// Fill `{names}` inside the template's strings. Values go in as text after
/// the template was parsed, so a quote in a title cannot break the JSON.
fn fill(v: &Value, vars: &BTreeMap<String, String>) -> Value {
    match v {
        Value::String(t) => {
            // One pass over the template, so a value that holds "{body}"
            // itself is never expanded again.
            let (mut out, mut rest) = (String::new(), t.as_str());
            while let Some(i) = rest.find('{') {
                out.push_str(&rest[..i]);
                rest = &rest[i..];
                let hit = rest
                    .find('}')
                    .and_then(|e| vars.get(&rest[1..e]).map(|x| (e, x)));
                match hit {
                    Some((e, x)) => {
                        out.push_str(x);
                        rest = &rest[e + 1..];
                    }
                    None => {
                        out.push('{');
                        rest = &rest[1..];
                    }
                }
            }
            out.push_str(rest);
            Value::String(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| fill(x, vars)).collect()),
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, x)| (k.clone(), fill(x, vars))).collect())
        }
        other => other.clone(),
    }
}

/// Check the options that matter for new tickets, and keep the custom ones
/// to custom connectors.
pub fn validate_ticket_options(c: &ConnectorCfg) -> Result<()> {
    if c.labels.len() > 20 || c.labels.iter().any(|l| l.trim().is_empty() || l.len() > 50) {
        return Err("labels: at most 20, each 1 to 50 characters".into());
    }
    if c.team.as_deref().is_some_and(|t| t.chars().count() > 80) {
        return Err("team is longer than 80 characters".into());
    }
    if c.issue_type.is_some() && !["jira", "mcp"].contains(&c.kind.as_str()) {
        return Err("issue_type is for Jira and MCP".into());
    }
    if c.kind != "mcp" && (c.server.is_some() || c.tool.is_some()) {
        return Err("server and tool are for an MCP connector (kind = \"mcp\")".into());
    }
    if c.kind != "custom" && !c.headers.is_empty() {
        return Err("headers are for a custom connector (kind = \"custom\")".into());
    }
    if !one_way(&c.kind) {
        if c.body.is_some() || c.key_path.is_some() || c.url_path.is_some() {
            return Err("body, key_path and url_path are for a custom or an MCP connector".into());
        }
        return Ok(());
    }
    if c.kind == "custom" && c.url.as_deref().unwrap_or("").is_empty() {
        return Err("a custom connector needs url: the address tickets are posted to".into());
    }
    if c.kind == "mcp" {
        let set = |v: &Option<String>| v.as_deref().is_some_and(|v| !v.trim().is_empty());
        if !set(&c.server) || !set(&c.tool) {
            return Err("an MCP connector needs server (its name in MCP & tools) and tool (the one that creates a ticket)".into());
        }
        if c.url.is_some() || c.email.is_some() || !c.token.is_empty() {
            return Err("an MCP connector has no url, email or token: they belong to the server in MCP & tools".into());
        }
    }
    if c.poll_minutes.is_some() || c.auto_run || c.query.is_some() || !c.states.is_empty() {
        return Err(format!(
            "a connector of kind {} only creates tickets: no query, poll_minutes, auto_run or states",
            c.kind
        ));
    }
    for (k, v) in &c.headers {
        let name_ok = !k.is_empty()
            && k.len() <= 128
            && k.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !name_ok || v.is_empty() || v.chars().any(char::is_control) {
            return Err(format!("headers: '{}' is not a valid header", k));
        }
        if let Some(n) = crate::deck::secrets::reference(v) {
            crate::deck::secrets::validate_name(n)?;
        }
    }
    if let Some(b) = &c.body {
        let v: Value = serde_json::from_str(b).map_err(|e| format!("body is not JSON: {}", e))?;
        if c.kind == "mcp" && !v.is_object() {
            return Err("body: an MCP tool takes a JSON object, {\"name\": \"value\"}".into());
        }
        let mut bad = Vec::new();
        unknown_names(&v, &mut bad);
        if !bad.is_empty() {
            return Err(format!(
                "body: unknown name {{{}}}; use {}",
                bad.join("}, {"),
                TEMPLATE.map(|t| format!("{{{}}}", t)).join(", ")
            ));
        }
    }
    for p in [&c.key_path, &c.url_path].into_iter().flatten() {
        if !p.starts_with('/') {
            return Err(format!(
                "'{}' is not a JSON pointer: start it with / (\"/result/number\")",
                p
            ));
        }
    }
    Ok(())
}

/// The arguments for an MCP tool that creates a ticket. indra fills in what it
/// recognises in the tool's own description of its input; the connector's
/// `body` adds the rest, and wins.
fn mcp_arguments(
    schema: &Value,
    cfg: &ConnectorCfg,
    vars: &BTreeMap<String, String>,
    labels: &[String],
) -> Result<Value> {
    let none = serde_json::Map::new();
    let props = schema["properties"].as_object().unwrap_or(&none);
    let takes = |p: &Value, kind: &str| match &p["type"] {
        Value::String(x) => x == kind,
        Value::Array(a) => a.iter().any(|x| x == kind),
        // Not said, or said in a way not worth reading: a string will do.
        _ => kind == "string",
    };
    // The first of these names the tool has, however it spells it.
    let named = |names: &[&str]| {
        names.iter().find_map(|n| {
            props.iter().find(|(k, _)| {
                let plain: String = k.chars().filter(char::is_ascii_alphanumeric).collect();
                plain.eq_ignore_ascii_case(n)
            })
        })
    };
    let mut args = serde_json::Map::new();
    let mut text = |names: &[&str], v: &str| {
        let Some((k, p)) = named(names).filter(|_| !v.is_empty()) else {
            return;
        };
        if takes(p, "string") {
            args.insert(k.clone(), json!(v));
        } else if let Some(n) = v
            .parse::<i64>()
            .ok()
            .filter(|_| takes(p, "integer") || takes(p, "number"))
        {
            args.insert(k.clone(), json!(n));
        }
    };
    text(
        &["title", "summary", "subject", "issuetitle", "name"],
        &vars["title"],
    );
    text(
        &[
            "markdowndescription",
            "description",
            "body",
            "content",
            "details",
        ],
        &vars["body"],
    );
    match cfg.project.split_once('/') {
        Some((owner, repo)) if named(&["owner"]).is_some() => {
            text(&["owner"], owner);
            text(&["repo", "repository"], repo);
        }
        _ => text(
            &[
                "projectkey",
                "projectid",
                "listid",
                "teamid",
                "teamkey",
                "team",
                "repo",
                "project",
            ],
            &cfg.project,
        ),
    }
    text(
        &["issuetypename", "issuetype"],
        cfg.issue_type.as_deref().unwrap_or("Bug"),
    );
    if let Some((k, p)) = named(&["labels", "tags"]) {
        if takes(p, "array") {
            args.insert(k.clone(), json!(labels));
        }
    }
    if let Some(tpl) = &cfg.body {
        let tpl = serde_json::from_str(tpl)
            .map_err(|e| format!("the connector's arguments are not JSON: {}", e))?;
        if let Value::Object(own) = fill(&tpl, vars) {
            args.extend(own);
        }
        // null: leave out what indra would fill in.
        args.retain(|_, v| !v.is_null());
    }
    let missing: Vec<&str> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|k| !args.contains_key(*k))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "it also needs {}: add it to the connector's arguments",
            missing.join(", ")
        ));
    }
    Ok(Value::Object(args))
}

/// The key and the address of the ticket an MCP tool says it created.
fn mcp_ticket(got: &Value, cfg: &ConnectorCfg) -> Result<(String, String)> {
    let said = got["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if got["isError"] == true {
        let why: String = said.trim().chars().take(300).collect();
        return Err(if why.is_empty() {
            "it could not create the ticket".into()
        } else {
            why
        });
    }
    let v = match &got["structuredContent"] {
        Value::Null => serde_json::from_str(&said).unwrap_or(Value::Null),
        x => x.clone(),
    };
    // The ticket itself, or one level down ({"issue": {...}}).
    let inner = ["issue", "ticket", "task", "result", "data"];
    let places: Vec<&Value> = std::iter::once(&v)
        .chain(inner.iter().filter_map(|k| v.get(*k)))
        .collect();
    let first = |path: &Option<String>, names: &[&str]| -> String {
        match path {
            Some(p) => v.pointer(p).map(crate::findings::text),
            None => names.iter().find_map(|n| {
                places
                    .iter()
                    .filter_map(|p| p.get(*n))
                    .find(|x| x.is_string() || x.is_number())
                    .map(crate::findings::text)
            }),
        }
        .unwrap_or_default()
    };
    let mut url = first(
        &cfg.url_path,
        &["html_url", "webUrl", "web_url", "permalink", "url"],
    );
    if url.is_empty() && cfg.url_path.is_none() && !v.is_object() {
        // Words, not JSON: "Created SEC-12: https://..."
        url = said
            .split(|c: char| c.is_whitespace() || "<>()[]\"'`".contains(c))
            .find(|w| w.starts_with("https://") || w.starts_with("http://"))
            .unwrap_or("")
            .trim_end_matches(['.', ',', ';', ':'])
            .to_string();
    }
    let mut key = first(&cfg.key_path, &["key", "identifier", "number"]);
    if key.is_empty() && !url.is_empty() {
        key = key_from(&url);
    }
    if key.is_empty() {
        key = first(&cfg.key_path, &["id"]);
    }
    let key: String = key.chars().filter(|c| !c.is_control()).take(120).collect();
    Ok((if key.is_empty() { "sent".into() } else { key }, url))
}

/// A ticket's key as people paste it: `#12`, or the ticket's address.
pub fn key_from(v: &str) -> String {
    let v = v.trim();
    let Some((_, rest)) = v.split_once("://") else {
        return v.trim_start_matches('#').to_string();
    };
    let path = rest.split(['?', '#']).next().unwrap_or("");
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    // Linear puts the title behind the key: /issue/ENG-12/the-title
    let after = parts.iter().position(|p| *p == "issue").map(|i| i + 1);
    after
        .and_then(|i| parts.get(i))
        .or(parts.last().filter(|_| parts.len() > 1))
        .unwrap_or(&"")
        .to_string()
}

/// Escape a value for a curl config file (a double-quoted string).
pub(crate) fn quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Percent-encode a query value.
pub fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{:02X}", b),
        })
        .collect()
}

pub(crate) fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// One HTTP request through curl. The JSON response, or an error that
/// names the status and the start of the body.
async fn http(method: &str, url: &str, auth: &str, body: Option<&Value>) -> Result<Value> {
    let auth = [("Authorization".to_string(), auth.to_string())];
    let text = http_text(method, url, &auth, body).await?;
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|e| format!("{} {}: not JSON ({})", method, url, e))
}

/// The same with any headers, and the response as text.
async fn http_text(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&Value>,
) -> Result<String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(format!("not an http(s) URL: {}", url));
    }
    let mut cfg = String::new();
    cfg.push_str("silent\nshow-error\nconnect-timeout = 10\nmax-time = 30\n");
    cfg.push_str(&format!(
        "request = {}\nurl = {}\n",
        quote(method),
        quote(url)
    ));
    for (k, v) in headers {
        if v.chars().any(char::is_control) {
            return Err(format!(
                "the value for the header {} has control characters",
                k
            ));
        }
        cfg.push_str(&format!("header = {}\n", quote(&format!("{}: {}", k, v))));
    }
    cfg.push_str("header = \"Accept: application/json\"\nheader = \"User-Agent: indra\"\n");
    if let Some(b) = body {
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        cfg.push_str(&format!("data-binary = {}\n", quote(&b.to_string())));
    }
    cfg.push_str("write-out = \"\\n%{http_code}\"\n");
    let curl = crate::deck::config::which("curl")
        .ok_or("curl is not installed (connectors use it for HTTPS)")?;
    let mut child = tokio::process::Command::new(curl)
        .args(["-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot run curl: {}", e))?;
    if let Some(mut i) = child.stdin.take() {
        i.write_all(cfg.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", text.as_str()));
    let code: u16 = code.trim().parse().unwrap_or(0);
    if code == 0 {
        return Err(format!(
            "{} {}: {}",
            method,
            url,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    if !(200..300).contains(&code) {
        let snippet: String = body.chars().take(300).collect();
        return Err(format!(
            "{} {} returned {}: {}",
            method,
            url,
            code,
            snippet.trim()
        ));
    }
    Ok(body.to_string())
}

/// Text from an Atlassian Document Format value.
fn adf_text(v: &Value) -> String {
    let mut out = String::new();
    fn walk(v: &Value, out: &mut String) {
        if let Some(t) = v.get("text").and_then(Value::as_str) {
            out.push_str(t);
        }
        if let Some(c) = v.get("content").and_then(Value::as_array) {
            for x in c {
                walk(x, out);
            }
            if matches!(
                v.get("type").and_then(Value::as_str),
                Some("paragraph" | "heading" | "listItem" | "codeBlock")
            ) {
                out.push('\n');
            }
        }
    }
    walk(v, &mut out);
    out.trim().to_string()
}

fn adf(text: &str) -> Value {
    json!({ "type": "doc", "version": 1, "content": text.split("\n\n").map(|p| json!({
        "type": "paragraph", "content": [{ "type": "text", "text": if p.is_empty() { " " } else { p } }]
    })).collect::<Vec<_>>() })
}

/// `**bold**` and `` `code` `` in one line, as Atlassian text nodes.
fn adf_inline(line: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut push = |text: &str, mark: Option<&str>| {
        if text.is_empty() {
            return;
        }
        let mut n = json!({ "type": "text", "text": text });
        if let Some(m) = mark {
            n["marks"] = json!([{ "type": m }]);
        }
        out.push(n);
    };
    let mut rest = line;
    while !rest.is_empty() {
        let next = [("**", "strong"), ("`", "code")]
            .into_iter()
            .filter_map(|(d, m)| {
                let a = rest.find(d)?;
                let b = rest[a + d.len()..].find(d)?;
                (b > 0).then_some((a, a + d.len(), a + d.len() + b, d.len(), m))
            })
            .min_by_key(|x| x.0);
        match next {
            Some((start, from, to, d, mark)) => {
                push(&rest[..start], None);
                push(&rest[from..to], Some(mark));
                rest = &rest[to + d..];
            }
            None => {
                push(rest, None);
                break;
            }
        }
    }
    out
}

/// The Markdown `publish::record` writes, as an Atlassian document: headings,
/// rules, paragraphs, and the bold and code inside them.
fn adf_markdown(text: &str) -> Value {
    let mut content: Vec<Value> = Vec::new();
    let mut para: Vec<Value> = Vec::new();
    let close = |para: &mut Vec<Value>, content: &mut Vec<Value>| {
        if !para.is_empty() {
            content.push(json!({ "type": "paragraph", "content": std::mem::take(para) }));
        }
    };
    for line in text.lines() {
        let l = line.trim();
        let hashes = l.chars().take_while(|c| *c == '#').count();
        let heading = (1..=6).contains(&hashes) && l[hashes..].starts_with(' ');
        if l.is_empty() || l == "---" || heading {
            close(&mut para, &mut content);
        }
        if heading {
            content.push(json!({ "type": "heading", "attrs": { "level": hashes }, "content": [{ "type": "text", "text": l[hashes..].trim() }] }));
        } else if l == "---" {
            content.push(json!({ "type": "rule" }));
        } else if !l.is_empty() {
            if !para.is_empty() {
                para.push(json!({ "type": "hardBreak" }));
            }
            para.extend(adf_inline(l));
        }
    }
    close(&mut para, &mut content);
    json!({ "type": "doc", "version": 1, "content": content })
}

/// A label without what trackers refuse (spaces, in Jira).
fn label(l: &str) -> String {
    l.split_whitespace().collect::<Vec<_>>().join("-")
}

/// The address of a ticket, when it is a web address.
fn web(u: String) -> String {
    if u.starts_with("https://") || u.starts_with("http://") {
        u
    } else {
        String::new()
    }
}

/// The word, and Linear's and ClickUp's number, for a severity.
fn priority(severity: &str) -> (&'static str, u8) {
    match severity {
        "critical" => ("Highest", 1),
        "high" => ("High", 2),
        "low" => ("Low", 4),
        "info" => ("Lowest", 4),
        _ => ("Medium", 3),
    }
}

fn s(v: &Value, ptr: &str) -> String {
    v.pointer(ptr)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

impl Tracker<'_> {
    fn base(&self) -> String {
        let d = match self.cfg.kind.as_str() {
            "github" => "https://api.github.com",
            "clickup" => "https://api.clickup.com",
            "linear" => "https://api.linear.app",
            _ => "",
        };
        self.cfg
            .url
            .clone()
            .unwrap_or_else(|| d.into())
            .trim_end_matches('/')
            .to_string()
    }

    fn auth(&self) -> String {
        match self.cfg.kind.as_str() {
            "jira" => format!(
                "Basic {}",
                base64(
                    format!("{}:{}", self.cfg.email.as_deref().unwrap_or(""), self.token)
                        .as_bytes()
                )
            ),
            "clickup" => self.token.clone(),
            // A Linear API key goes as it is; an OAuth token is a bearer.
            "linear" if self.token.starts_with("lin_api_") => self.token.clone(),
            _ => format!("Bearer {}", self.token),
        }
    }

    /// One Linear GraphQL call; GraphQL errors are errors.
    async fn linear(&self, query: &str, variables: Value) -> Result<Value> {
        let v = http(
            "POST",
            &format!("{}/graphql", self.base()),
            &self.auth(),
            Some(&json!({ "query": query, "variables": variables })),
        )
        .await?;
        if let Some(e) = v
            .get("errors")
            .and_then(Value::as_array)
            .filter(|e| !e.is_empty())
        {
            return Err(format!(
                "Linear: {}",
                e.iter()
                    .filter_map(|x| x.get("message").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        Ok(v.get("data").cloned().unwrap_or(Value::Null))
    }

    /// A Linear issue's id and its team's workflow states, from its key (ENG-12).
    async fn linear_issue(&self, key: &str) -> Result<(String, Vec<Value>)> {
        let d = self
            .linear(
                "query($id:String!){ issue(id:$id){ id team{ states{ nodes{ id name } } } } }",
                json!({ "id": key }),
            )
            .await?;
        let id = s(&d, "/issue/id");
        if id.is_empty() {
            return Err(format!("Linear has no issue {}", key));
        }
        let states = d
            .pointer("/issue/team/states/nodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok((id, states))
    }

    /// Open items matching the connector's filter, across pages (at most
    /// MAX_ITEMS).
    pub async fn list(&self) -> Result<Vec<Remote>> {
        let (b, p) = (self.base(), &self.cfg.project);
        match self.cfg.kind.as_str() {
            "jira" => {
                let jql = match &self.cfg.query {
                    Some(q) if !q.trim().is_empty() => {
                        format!("project = \"{}\" AND ({}) ORDER BY created DESC", p, q)
                    }
                    _ => format!(
                        "project = \"{}\" AND statusCategory != Done ORDER BY created DESC",
                        p
                    ),
                };
                let mut issues: Vec<Value> = Vec::new();
                let mut token: Option<String> = None;
                loop {
                    let mut url = format!(
                        "{}/rest/api/3/search/jql?jql={}&fields=summary,description,status&maxResults=100",
                        b,
                        encode(&jql)
                    );
                    if let Some(t) = &token {
                        url.push_str(&format!("&nextPageToken={}", encode(t)));
                    }
                    let v = http("GET", &url, &self.auth(), None).await?;
                    issues.extend(
                        v.get("issues")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default(),
                    );
                    token = v
                        .get("nextPageToken")
                        .and_then(Value::as_str)
                        .filter(|t| !t.is_empty())
                        .map(String::from);
                    let last = v
                        .get("isLast")
                        .and_then(Value::as_bool)
                        .unwrap_or(token.is_none());
                    if last || token.is_none() || issues.len() >= MAX_ITEMS {
                        break;
                    }
                }
                issues.truncate(MAX_ITEMS);
                Ok(issues
                    .iter()
                    .map(|i| {
                        let key = s(i, "/key");
                        Remote {
                            url: format!("{}/browse/{}", b, key),
                            title: s(i, "/fields/summary"),
                            body: i
                                .pointer("/fields/description")
                                .map(adf_text)
                                .unwrap_or_default(),
                            state: s(i, "/fields/status/name"),
                            key,
                        }
                    })
                    .collect())
            }
            "github" => {
                let mut all: Vec<Value> = Vec::new();
                for page in 1..=(MAX_ITEMS / 100) {
                    let mut url = format!(
                        "{}/repos/{}/issues?state=open&per_page=100&page={}",
                        b, p, page
                    );
                    if let Some(q) = self.cfg.query.as_ref().filter(|q| !q.trim().is_empty()) {
                        url.push_str(&format!("&labels={}", encode(q)));
                    }
                    let v = http("GET", &url, &self.auth(), None).await?;
                    let got = v.as_array().cloned().unwrap_or_default();
                    let n = got.len();
                    all.extend(got);
                    if n < 100 {
                        break;
                    }
                }
                Ok(all
                    .iter()
                    .filter(|i| i.get("pull_request").is_none())
                    .map(|i| Remote {
                        key: i.get("number").map(|n| n.to_string()).unwrap_or_default(),
                        title: s(i, "/title"),
                        body: s(i, "/body"),
                        url: s(i, "/html_url"),
                        state: s(i, "/state"),
                    })
                    .collect())
            }
            "clickup" => {
                let mut base_url = format!(
                    "{}/api/v2/list/{}/task?archived=false&include_closed=false",
                    b,
                    encode(p)
                );
                for st in self
                    .cfg
                    .query
                    .iter()
                    .flat_map(|q| q.split(','))
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                {
                    base_url.push_str(&format!("&statuses%5B%5D={}", encode(st)));
                }
                let mut tasks: Vec<Value> = Vec::new();
                for page in 0..(MAX_ITEMS / 100) {
                    let v = http(
                        "GET",
                        &format!("{}&page={}", base_url, page),
                        &self.auth(),
                        None,
                    )
                    .await?;
                    let got = v
                        .get("tasks")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let empty = got.is_empty();
                    tasks.extend(got);
                    if empty || v.get("last_page").and_then(Value::as_bool).unwrap_or(true) {
                        break;
                    }
                }
                tasks.truncate(MAX_ITEMS);
                Ok(tasks
                    .iter()
                    .map(|t| Remote {
                        key: s(t, "/id"),
                        title: s(t, "/name"),
                        body: {
                            let tc = s(t, "/text_content");
                            if tc.is_empty() {
                                s(t, "/description")
                            } else {
                                tc
                            }
                        },
                        url: s(t, "/url"),
                        state: s(t, "/status/status"),
                    })
                    .collect())
            }
            "linear" => {
                // The team by its key (ENG); open means not completed or
                // canceled; the filter, if any, is a label name.
                let mut filter = json!({
                    "team": { "key": { "eq": p } },
                    "state": { "type": { "nin": ["completed", "canceled"] } },
                });
                if let Some(q) = self.cfg.query.as_ref().filter(|q| !q.trim().is_empty()) {
                    filter["labels"] = json!({ "some": { "name": { "eq": q.trim() } } });
                }
                let mut nodes: Vec<Value> = Vec::new();
                let mut after: Option<String> = None;
                loop {
                    let d = self
                        .linear(
                            "query($filter:IssueFilter,$after:String){ issues(first:100, after:$after, filter:$filter){ nodes{ identifier title description url state{ name } } pageInfo{ hasNextPage endCursor } } }",
                            json!({ "filter": filter, "after": after }),
                        )
                        .await?;
                    nodes.extend(
                        d.pointer("/issues/nodes")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default(),
                    );
                    let more = d
                        .pointer("/issues/pageInfo/hasNextPage")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    after = d
                        .pointer("/issues/pageInfo/endCursor")
                        .and_then(Value::as_str)
                        .map(String::from);
                    if !more || after.is_none() || nodes.len() >= MAX_ITEMS {
                        break;
                    }
                }
                nodes.truncate(MAX_ITEMS);
                Ok(nodes
                    .iter()
                    .map(|i| Remote {
                        key: s(i, "/identifier"),
                        title: s(i, "/title"),
                        body: s(i, "/description"),
                        url: s(i, "/url"),
                        state: s(i, "/state/name"),
                    })
                    .collect())
            }
            k if one_way(k) => Err("this connector only creates tickets: nothing to import".into()),
            k => Err(format!("unknown connector kind '{}'", k)),
        }
    }

    pub async fn comment(&self, key: &str, text: &str) -> Result<()> {
        let b = self.base();
        match self.cfg.kind.as_str() {
            "jira" => {
                http(
                    "POST",
                    &format!("{}/rest/api/3/issue/{}/comment", b, encode(key)),
                    &self.auth(),
                    Some(&json!({ "body": adf(text) })),
                )
                .await
            }
            "github" => {
                http(
                    "POST",
                    &format!(
                        "{}/repos/{}/issues/{}/comments",
                        b,
                        self.cfg.project,
                        encode(key)
                    ),
                    &self.auth(),
                    Some(&json!({ "body": text })),
                )
                .await
            }
            "clickup" => {
                http(
                    "POST",
                    &format!("{}/api/v2/task/{}/comment", b, encode(key)),
                    &self.auth(),
                    Some(&json!({ "comment_text": text, "notify_all": false })),
                )
                .await
            }
            "linear" => {
                let (id, _) = self.linear_issue(key).await?;
                self.linear(
                    "mutation($input:CommentCreateInput!){ commentCreate(input:$input){ success } }",
                    json!({ "input": { "issueId": id, "body": text } }),
                )
                .await
            }
            k => Err(format!("unknown connector kind '{}'", k)),
        }
        .map(|_| ())
    }

    /// Create a ticket.
    pub async fn create(&self, t: &NewTicket) -> Result<Remote> {
        let (b, p) = (self.base(), &self.cfg.project);
        let mut labels: Vec<String> = t
            .labels
            .iter()
            .chain(&self.cfg.labels)
            .map(|l| label(l))
            .collect();
        let mut seen = std::collections::HashSet::new();
        labels.retain(|l| !l.is_empty() && seen.insert(l.clone()));
        let (word, number) = priority(&t.severity);
        let title: String = t.title.chars().take(250).collect();
        let made = |key: String, url: String, state: String| Remote {
            key,
            title: title.clone(),
            body: t.body.clone(),
            url: web(url),
            state,
        };
        match self.cfg.kind.as_str() {
            "jira" => {
                labels.push(format!("indra-fp-{}", t.fingerprint));
                let mut fields = json!({
                    "project": { "key": p },
                    "summary": title,
                    "description": adf_markdown(&t.body),
                    "issuetype": { "name": self.cfg.issue_type.as_deref().unwrap_or("Bug") },
                    "labels": labels,
                    "priority": { "name": word },
                });
                // A project without a priority or labels field refuses them
                // by name: leave out the one it names and try again.
                loop {
                    let r = http(
                        "POST",
                        &format!("{}/rest/api/3/issue", b),
                        &self.auth(),
                        Some(&json!({ "fields": fields })),
                    )
                    .await;
                    match r {
                        Ok(v) => {
                            let key = s(&v, "/key");
                            if key.is_empty() {
                                return Err("Jira did not say which issue it created".into());
                            }
                            let url = format!("{}/browse/{}", b, key);
                            return Ok(made(key, url, String::new()));
                        }
                        Err(e) => {
                            let refused = ["priority", "labels"].into_iter().find(|f| {
                                e.contains(" returned 400")
                                    && e.contains(&format!("\"{}\":", f))
                                    && fields.get(f).is_some()
                            });
                            match refused {
                                Some(f) => {
                                    fields.as_object_mut().map(|o| o.remove(f));
                                }
                                None => return Err(e),
                            }
                        }
                    }
                }
            }
            "github" => {
                let v = http(
                    "POST",
                    &format!("{}/repos/{}/issues", b, p),
                    &self.auth(),
                    Some(&json!({ "title": title, "body": t.body, "labels": labels })),
                )
                .await?;
                let key = v.get("number").map(|n| n.to_string()).unwrap_or_default();
                if key.is_empty() {
                    return Err("GitHub did not say which issue it created".into());
                }
                Ok(made(key, s(&v, "/html_url"), s(&v, "/state")))
            }
            "clickup" => {
                let v = http(
                    "POST",
                    &format!("{}/api/v2/list/{}/task", b, encode(p)),
                    &self.auth(),
                    Some(&json!({ "name": title, "markdown_description": t.body, "tags": labels, "priority": number })),
                )
                .await?;
                let key = s(&v, "/id");
                if key.is_empty() {
                    return Err("ClickUp did not say which task it created".into());
                }
                Ok(made(key, s(&v, "/url"), s(&v, "/status/status")))
            }
            "linear" => {
                let d = self
                    .linear(
                        "query($key:String!){ teams(filter:{key:{eq:$key}}){ nodes{ id } } }",
                        json!({ "key": p }),
                    )
                    .await?;
                let team = s(&d, "/teams/nodes/0/id");
                if team.is_empty() {
                    return Err(format!("Linear has no team with the key {}", p));
                }
                let d = self
                    .linear(
                        "mutation($input:IssueCreateInput!){ issueCreate(input:$input){ success issue{ identifier url state{ name } } } }",
                        json!({ "input": { "teamId": team, "title": title, "description": t.body, "priority": number } }),
                    )
                    .await?;
                let key = s(&d, "/issueCreate/issue/identifier");
                if key.is_empty() {
                    return Err("Linear did not create the issue".into());
                }
                Ok(made(
                    key,
                    s(&d, "/issueCreate/issue/url"),
                    s(&d, "/issueCreate/issue/state/name"),
                ))
            }
            "custom" => {
                let vars = self.vars(t, &title, &labels);
                let body = match &self.cfg.body {
                    Some(tpl) => fill(
                        &serde_json::from_str(tpl)
                            .map_err(|e| format!("the connector's body is not JSON: {}", e))?,
                        &vars,
                    ),
                    None => {
                        let mut v = json!(vars);
                        v["labels"] = json!(labels);
                        v["source"] = json!("indra");
                        v
                    }
                };
                let mut headers: Vec<(String, String)> = Vec::new();
                if !self.token.is_empty() {
                    headers.push(("Authorization".into(), format!("Bearer {}", self.token)));
                }
                headers.extend(self.headers.iter().map(|(k, v)| (k.clone(), v.clone())));
                let text = http_text("POST", &b, &headers, Some(&body)).await?;
                // Any reply will do ("ok" from a chat webhook): the key and
                // the address only when it is JSON that has them.
                let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                let at = |p: &Option<String>| {
                    p.as_deref()
                        .and_then(|p| v.pointer(p))
                        .map(crate::findings::text)
                        .unwrap_or_default()
                };
                let key: String = at(&self.cfg.key_path).chars().take(120).collect();
                let key = if key.is_empty() { "sent".into() } else { key };
                Ok(made(key, at(&self.cfg.url_path), String::new()))
            }
            "mcp" => {
                let (key, url) = self.mcp_create(t, &title, &labels).await?;
                Ok(made(key, url, String::new()))
            }
            k => Err(format!("unknown connector kind '{}'", k)),
        }
    }

    /// What a template can name.
    fn vars(&self, t: &NewTicket, title: &str, labels: &[String]) -> BTreeMap<String, String> {
        let mut vars = t.fields.clone();
        for (k, v) in [
            ("title", title.to_string()),
            ("body", t.body.clone()),
            ("severity", t.severity.clone()),
            ("priority", priority(&t.severity).0.to_string()),
            ("fingerprint", t.fingerprint.clone()),
            ("labels", labels.join(", ")),
            ("project", self.cfg.project.clone()),
            ("team", self.cfg.team.clone().unwrap_or_default()),
        ] {
            vars.insert(k.into(), v);
        }
        // A name the finding has no value for is left empty.
        for k in TEMPLATE {
            vars.entry(k.into()).or_default();
        }
        vars
    }

    /// Create a ticket with an MCP server's tool: its key and its address.
    async fn mcp_create(
        &self,
        t: &NewTicket,
        title: &str,
        labels: &[String],
    ) -> Result<(String, String)> {
        let name = self.cfg.tool.as_deref().unwrap_or("");
        let at = |e: String| {
            format!(
                "MCP server '{}': {}",
                self.cfg.server.as_deref().unwrap_or(""),
                e
            )
        };
        let server = self.server.as_ref().ok_or("no MCP server")?;
        let mut held = self.session.lock().await;
        let mut client = match held.take() {
            Some(c) => c,
            None => Client::open(server).await.map_err(at)?,
        };
        let tools = client.tools().await.map_err(at)?;
        let tool = tools.iter().find(|x| x["name"] == name).ok_or_else(|| {
            let names: Vec<&str> = tools.iter().filter_map(|x| x["name"].as_str()).collect();
            at(format!(
                "it has no tool '{}', only {}",
                name,
                names.join(", ")
            ))
        })?;
        let args = mcp_arguments(
            &tool["inputSchema"],
            self.cfg,
            &self.vars(t, title, labels),
            labels,
        )
        .map_err(|e| at(format!("{}: {}", name, e)))?;
        // From here on it may have been created, whatever goes wrong.
        let got = client
            .call(name, &args)
            .await
            .map_err(|e| at(format!("{} (look in the tracker before you try again)", e)))?;
        *held = Some(client);
        mcp_ticket(&got, self.cfg).map_err(|e| at(format!("{}: {}", name, e)))
    }

    /// The ticket that already exists for a finding, by its fingerprint. A
    /// custom or MCP connector cannot be searched: none.
    pub async fn find(&self, fingerprint: &str) -> Result<Option<Remote>> {
        if fingerprint.len() < 8 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("not a fingerprint".into());
        }
        let (b, p) = (self.base(), &self.cfg.project);
        let mark = format!("indra-fingerprint: {}", fingerprint);
        match self.cfg.kind.as_str() {
            "jira" => {
                let jql = format!(
                    "project = \"{}\" AND (labels = \"indra-fp-{}\" OR text ~ \"{}\") ORDER BY created DESC",
                    p, fingerprint, fingerprint
                );
                let v = http(
                    "GET",
                    &format!(
                        "{}/rest/api/3/search/jql?jql={}&fields=summary,status&maxResults=1",
                        b,
                        encode(&jql)
                    ),
                    &self.auth(),
                    None,
                )
                .await?;
                Ok(v.pointer("/issues/0").map(|i| {
                    let key = s(i, "/key");
                    Remote {
                        url: web(format!("{}/browse/{}", b, key)),
                        title: s(i, "/fields/summary"),
                        body: String::new(),
                        state: s(i, "/fields/status/name"),
                        key,
                    }
                }))
            }
            "github" => {
                let q = format!("\"{}\" in:body repo:{} is:issue", mark, p);
                let v = http(
                    "GET",
                    &format!("{}/search/issues?per_page=1&q={}", b, encode(&q)),
                    &self.auth(),
                    None,
                )
                .await?;
                Ok(v.pointer("/items/0").map(|i| Remote {
                    key: i.get("number").map(|n| n.to_string()).unwrap_or_default(),
                    title: s(i, "/title"),
                    body: String::new(),
                    url: web(s(i, "/html_url")),
                    state: s(i, "/state"),
                }))
            }
            "linear" => {
                let d = self
                    .linear(
                        "query($filter:IssueFilter){ issues(first:1, filter:$filter){ nodes{ identifier title url state{ name } } } }",
                        json!({ "filter": { "team": { "key": { "eq": p } }, "description": { "contains": mark } } }),
                    )
                    .await?;
                Ok(d.pointer("/issues/nodes/0").map(|i| Remote {
                    key: s(i, "/identifier"),
                    title: s(i, "/title"),
                    body: String::new(),
                    url: web(s(i, "/url")),
                    state: s(i, "/state/name"),
                }))
            }
            // ClickUp has no text search: look through the list's open tasks.
            "clickup" => Ok(self.list().await?.into_iter().find(|r| {
                r.body.contains(&mark)
                    // Markdown may come back with the dash escaped.
                    || r.body.contains(&mark.replace('-', "\\-"))
            })),
            k if one_way(k) => Ok(None),
            k => Err(format!("unknown connector kind '{}'", k)),
        }
    }

    /// A ticket as it is now: its address, its state, and whether the
    /// tracker counts that state as done.
    pub async fn status(&self, key: &str) -> Result<(Remote, bool)> {
        let b = self.base();
        let (title, url, state, done) = match self.cfg.kind.as_str() {
            "jira" => {
                let v = http(
                    "GET",
                    &format!(
                        "{}/rest/api/3/issue/{}?fields=summary,status",
                        b,
                        encode(key)
                    ),
                    &self.auth(),
                    None,
                )
                .await?;
                (
                    s(&v, "/fields/summary"),
                    format!("{}/browse/{}", b, key),
                    s(&v, "/fields/status/name"),
                    s(&v, "/fields/status/statusCategory/key") == "done",
                )
            }
            "github" => {
                let v = http(
                    "GET",
                    &format!("{}/repos/{}/issues/{}", b, self.cfg.project, encode(key)),
                    &self.auth(),
                    None,
                )
                .await?;
                let st = s(&v, "/state");
                let done = st == "closed";
                (s(&v, "/title"), s(&v, "/html_url"), st, done)
            }
            "clickup" => {
                let v = http(
                    "GET",
                    &format!("{}/api/v2/task/{}", b, encode(key)),
                    &self.auth(),
                    None,
                )
                .await?;
                let done = ["done", "closed"].contains(&s(&v, "/status/type").as_str());
                (s(&v, "/name"), s(&v, "/url"), s(&v, "/status/status"), done)
            }
            "linear" => {
                let d = self
                    .linear(
                        "query($id:String!){ issue(id:$id){ title url state{ name type } } }",
                        json!({ "id": key }),
                    )
                    .await?;
                let done = ["completed", "canceled"].contains(&s(&d, "/issue/state/type").as_str());
                (
                    s(&d, "/issue/title"),
                    s(&d, "/issue/url"),
                    s(&d, "/issue/state/name"),
                    done,
                )
            }
            k if one_way(k) => return Err("this connector cannot be asked for a ticket".into()),
            k => return Err(format!("unknown connector kind '{}'", k)),
        };
        Ok((
            Remote {
                key: key.to_string(),
                title,
                body: String::new(),
                url: web(url),
                state,
            },
            done,
        ))
    }

    /// Move an item to a state, by its name in the tracker.
    pub async fn transition(&self, key: &str, state: &str) -> Result<()> {
        let b = self.base();
        match self.cfg.kind.as_str() {
            "jira" => {
                let url = format!("{}/rest/api/3/issue/{}/transitions", b, encode(key));
                let v = http("GET", &url, &self.auth(), None).await?;
                let want = state.to_lowercase();
                let t = v
                    .get("transitions")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .find(|t| {
                        s(t, "/to/name").to_lowercase() == want
                            || s(t, "/name").to_lowercase() == want
                    })
                    .ok_or_else(|| {
                        format!("Jira offers no transition to '{}' for {}", state, key)
                    })?;
                http(
                    "POST",
                    &url,
                    &self.auth(),
                    Some(&json!({ "transition": { "id": s(&t, "/id") } })),
                )
                .await
                .map(|_| ())
            }
            "github" => {
                let issue = format!("{}/repos/{}/issues/{}", b, self.cfg.project, encode(key));
                match state {
                    "open" | "closed" => http(
                        "PATCH",
                        &issue,
                        &self.auth(),
                        Some(&json!({ "state": state })),
                    )
                    .await
                    .map(|_| ()),
                    label => {
                        // A state is a label; drop the labels of the other mapped states.
                        for other in self
                            .cfg
                            .states
                            .values()
                            .filter(|x| x.as_str() != label && *x != "open" && *x != "closed")
                        {
                            let _ = http(
                                "DELETE",
                                &format!("{}/labels/{}", issue, encode(other)),
                                &self.auth(),
                                None,
                            )
                            .await;
                        }
                        http(
                            "POST",
                            &format!("{}/labels", issue),
                            &self.auth(),
                            Some(&json!({ "labels": [label] })),
                        )
                        .await
                        .map(|_| ())
                    }
                }
            }
            "clickup" => http(
                "PUT",
                &format!("{}/api/v2/task/{}", b, encode(key)),
                &self.auth(),
                Some(&json!({ "status": state })),
            )
            .await
            .map(|_| ()),
            "linear" => {
                let (id, states) = self.linear_issue(key).await?;
                let want = state.to_lowercase();
                let st = states
                    .iter()
                    .find(|x| s(x, "/name").to_lowercase() == want)
                    .ok_or_else(|| format!("Linear's team has no state '{}' for {}", state, key))?;
                let d = self
                    .linear(
                        "mutation($id:String!,$input:IssueUpdateInput!){ issueUpdate(id:$id, input:$input){ success } }",
                        json!({ "id": id, "input": { "stateId": s(st, "/id") } }),
                    )
                    .await?;
                if d.pointer("/issueUpdate/success") == Some(&json!(true)) {
                    Ok(())
                } else {
                    Err(format!("Linear did not move {} to '{}'", key, state))
                }
            }
            k => Err(format!("unknown connector kind '{}'", k)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in for all four trackers, paging the way each one does.
    async fn fake() -> (String, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
        use axum::extract::{Query, Request};
        use std::collections::HashMap;
        let seen: std::sync::Arc<std::sync::Mutex<Vec<Value>>> = Default::default();
        let s2 = seen.clone();
        let issues = |n: usize, from: usize| -> Vec<Value> {
            (from..from + n).map(|i| json!({ "number": i, "title": format!("t{}", i), "body": "", "html_url": "", "state": "open" })).collect()
        };
        let app = axum::Router::new()
            .route("/repos/o/r/issues", axum::routing::get(move |Query(q): Query<HashMap<String, String>>| async move {
                let mut v = if q.get("page").map(String::as_str) == Some("1") { issues(100, 0) } else { issues(30, 100) };
                v[0]["pull_request"] = json!({});
                axum::Json(json!(v))
            }))
            .route("/rest/api/3/search/jql", axum::routing::get(|Query(q): Query<HashMap<String, String>>| async move {
                let page2 = q.get("nextPageToken").map(String::as_str) == Some("t2");
                let n = if page2 { 5 } else { 100 };
                let list: Vec<Value> = (0..n).map(|i| json!({ "key": format!("SEC-{}", i), "fields": { "summary": "s", "status": { "name": "To Do" } } })).collect();
                axum::Json(if page2 { json!({ "issues": list, "isLast": true }) } else { json!({ "issues": list, "nextPageToken": "t2", "isLast": false }) })
            }))
            .route("/api/v2/list/L1/task", axum::routing::get(|Query(q): Query<HashMap<String, String>>| async move {
                let p1 = q.get("page").map(String::as_str) == Some("1");
                let n = if p1 { 3 } else { 100 };
                let list: Vec<Value> = (0..n).map(|i| json!({ "id": format!("c{}", i), "name": "n", "status": { "status": "open" } })).collect();
                axum::Json(json!({ "tasks": list, "last_page": p1 }))
            }))
            .route("/graphql", axum::routing::post(move |req: Request| {
                let seen = s2.clone();
                async move {
                    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    let b: Value = serde_json::from_slice(&axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap()).unwrap();
                    seen.lock().unwrap().push(json!({ "auth": auth, "body": b }));
                    let q = b["query"].as_str().unwrap_or("");
                    let v = &b["variables"];
                    axum::Json(if q.contains("issues(") {
                        if v["after"].is_null() {
                            json!({ "data": { "issues": { "nodes": [{ "identifier": "ENG-1", "title": "a", "url": "u1", "state": { "name": "Todo" } }, { "identifier": "ENG-2", "title": "b", "state": { "name": "Todo" } }], "pageInfo": { "hasNextPage": true, "endCursor": "c1" } } } })
                        } else {
                            json!({ "data": { "issues": { "nodes": [{ "identifier": "ENG-3", "title": "c", "state": { "name": "In Progress" } }], "pageInfo": { "hasNextPage": false, "endCursor": "c2" } } } })
                        }
                    } else if q.contains("issue(id") {
                        if v["id"] == "ENG-404" {
                            json!({ "data": { "issue": null }, "errors": [{ "message": "Entity not found" }] })
                        } else {
                            json!({ "data": { "issue": { "id": "uuid-1", "team": { "states": { "nodes": [{ "id": "s-rev", "name": "In Review" }, { "id": "s-done", "name": "Done" }] } } } } })
                        }
                    } else if q.contains("commentCreate") {
                        json!({ "data": { "commentCreate": { "success": true } } })
                    } else {
                        json!({ "data": { "issueUpdate": { "success": true } } })
                    })
                }
            }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, seen)
    }

    fn cfg(kind: &str, url: &str, project: &str, query: Option<&str>) -> ConnectorCfg {
        serde_json::from_value(json!({ "name": "c", "kind": kind, "url": url, "project": project, "query": query, "token": "secret:t" })).unwrap()
    }

    #[tokio::test]
    async fn every_tracker_pages_and_linear_works() {
        if crate::deck::config::which("curl").is_none() {
            return;
        }
        let (url, seen) = fake().await;
        fn t(c: &ConnectorCfg) -> Tracker<'_> {
            Tracker {
                cfg: c,
                token: "lin_api_k".into(),
                headers: Default::default(),
                server: None,
                session: Default::default(),
            }
        }
        let gh = cfg("github", &url, "o/r", None);
        assert_eq!(t(&gh).list().await.unwrap().len(), 128); // 130 less a pull request per page
        let jira = cfg("jira", &url, "SEC", None);
        assert_eq!(t(&jira).list().await.unwrap().len(), 105);
        let cu = cfg("clickup", &url, "L1", None);
        assert_eq!(t(&cu).list().await.unwrap().len(), 103);

        let lin = cfg("linear", &url, "ENG", Some("agent"));
        let items = t(&lin).list().await.unwrap();
        assert_eq!(
            items.iter().map(|i| i.key.as_str()).collect::<Vec<_>>(),
            vec!["ENG-1", "ENG-2", "ENG-3"]
        );
        assert_eq!(items[2].state, "In Progress");
        t(&lin).comment("ENG-1", "done by indra").await.unwrap();
        t(&lin).transition("ENG-1", "in review").await.unwrap();
        assert!(t(&lin)
            .transition("ENG-1", "Shipped")
            .await
            .unwrap_err()
            .contains("no state 'Shipped'"));
        assert!(t(&lin)
            .comment("ENG-404", "x")
            .await
            .unwrap_err()
            .contains("Entity not found"));
        let log = seen.lock().unwrap().clone();
        // A Linear API key goes as it is, not as a bearer token.
        assert_eq!(log[0]["auth"], "lin_api_k");
        let f = &log[0]["body"]["variables"]["filter"];
        assert_eq!(f["team"]["key"]["eq"], "ENG");
        assert_eq!(f["labels"]["some"]["name"]["eq"], "agent");
        assert!(log.iter().any(
            |x| x["body"]["variables"]["input"]["body"] == "done by indra"
                && x["body"]["variables"]["input"]["issueId"] == "uuid-1"
        ));
        assert!(log
            .iter()
            .any(|x| x["body"]["variables"]["input"]["stateId"] == "s-rev"));
    }

    #[test]
    fn a_custom_body_is_filled_as_text() {
        let vars: BTreeMap<String, String> = [("title", "a \"b\" {body}"), ("body", "B\nC")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let tpl = json!({ "t": "[{title}]", "n": [1, "{body}"], "x": "{nope} {", "{title}": true });
        assert_eq!(
            fill(&tpl, &vars),
            json!({ "t": "[a \"b\" {body}]", "n": [1, "B\nC"], "x": "{nope} {", "{title}": true })
        );
    }

    #[test]
    fn markdown_for_jira() {
        let d = adf_markdown("# Top\n\n**Where:** `a.py:7`\nsecond\n\n---\nend ** alone");
        let kinds: Vec<&str> = d["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["type"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["heading", "paragraph", "rule", "paragraph"]);
        let p = &d["content"][1]["content"];
        assert_eq!(p[0]["marks"][0]["type"], "strong");
        assert_eq!(p[2]["text"], "a.py:7");
        assert_eq!(p[2]["marks"][0]["type"], "code");
        assert_eq!(p[3]["type"], "hardBreak");
        assert_eq!(d["content"][3]["content"][0]["text"], "end ** alone");
        // Nothing Jira refuses: no empty text, whatever the input.
        assert!(!adf_markdown("****\n\n``\n#\n")
            .to_string()
            .contains("\"text\":\"\""));
    }

    #[test]
    fn ticket_options_are_checked() {
        let c = |v: Value| -> std::result::Result<(), String> {
            let mut b = json!({ "name": "c", "kind": "custom", "url": "https://x.example/h" });
            for (k, x) in v.as_object().unwrap() {
                b[k] = x.clone();
            }
            validate_ticket_options(&serde_json::from_value(b).unwrap())
        };
        assert!(c(json!({})).is_ok());
        assert!(c(json!({ "headers": { "X-Key": "secret:k" }, "body": "{\"a\": \"{title}\"}", "key_path": "/id" })).is_ok());
        for (bad, why) in [
            (json!({ "url": "" }), "needs url"),
            (json!({ "body": "{title}" }), "not JSON"),
            (json!({ "body": "{\"a\": \"{titel}\"}" }), "{titel}"),
            (json!({ "headers": { "X Y": "1" } }), "not a valid header"),
            (
                json!({ "headers": { "X": "a\r\nB: c" } }),
                "not a valid header",
            ),
            (json!({ "key_path": "id" }), "JSON pointer"),
            (json!({ "auto_run": true }), "only creates tickets"),
            (
                json!({ "kind": "jira", "body": "{}" }),
                "a custom or an MCP",
            ),
            (json!({ "kind": "github", "issue_type": "Bug" }), "for Jira"),
            (json!({ "server": "s" }), "for an MCP connector"),
            (
                json!({ "kind": "mcp", "url": null, "server": "s" }),
                "and tool",
            ),
            (
                json!({ "kind": "mcp", "server": "s", "tool": "t" }),
                "no url",
            ),
            (
                json!({ "kind": "mcp", "url": null, "server": "s", "tool": "t", "body": "[]" }),
                "JSON object",
            ),
            (
                json!({ "kind": "mcp", "url": null, "server": "s", "tool": "t", "auto_run": true }),
                "only creates tickets",
            ),
            (json!({ "labels": [" "] }), "labels"),
        ] {
            let e = c(bad.clone()).unwrap_err();
            assert!(e.contains(why), "{}: {}", bad, e);
        }
    }

    #[test]
    fn an_mcp_tool_gets_the_arguments_it_describes() {
        let c = |v: Value| -> ConnectorCfg {
            let mut b =
                json!({ "name": "c", "kind": "mcp", "server": "s", "tool": "t", "project": "SEC" });
            for (k, x) in v.as_object().unwrap() {
                b[k] = x.clone();
            }
            serde_json::from_value(b).unwrap()
        };
        let vars: BTreeMap<String, String> = [("title", "T"), ("body", "B"), ("severity", "high")]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into();
        let labels = vec!["security".to_string()];
        // The way Jira servers describe it: one thing only a person knows.
        let jira = json!({ "properties": {
            "cloudId": { "type": "string" }, "projectKey": { "type": "string" }, "issueTypeName": { "type": "string" },
            "summary": { "type": "string" }, "description": { "type": ["string", "null"] }, "parent": { "type": "string" } },
            "required": ["cloudId", "projectKey", "issueTypeName", "summary"] });
        let e = mcp_arguments(&jira, &c(json!({})), &vars, &labels).unwrap_err();
        assert!(e.contains("needs cloudId:"), "{}", e);
        assert_eq!(
            mcp_arguments(&jira, &c(json!({ "body": "{\"cloudId\": \"c1\", \"summary\": \"[{severity}] {title}\"}" })), &vars, &labels).unwrap(),
            json!({ "cloudId": "c1", "projectKey": "SEC", "issueTypeName": "Bug", "summary": "[high] T", "description": "B" })
        );
        // GitHub's way, with labels; null leaves one out.
        let gh = json!({ "properties": { "owner": { "type": "string" }, "repo": { "type": "string" }, "title": { "type": "string" },
            "body": { "type": "string" }, "labels": { "type": "array" } }, "required": ["owner", "repo", "title"] });
        assert_eq!(
            mcp_arguments(&gh, &c(json!({ "project": "o/r" })), &vars, &labels).unwrap(),
            json!({ "owner": "o", "repo": "r", "title": "T", "body": "B", "labels": ["security"] })
        );
        assert_eq!(
            mcp_arguments(
                &gh,
                &c(json!({ "project": "o/r", "body": "{\"labels\": null}" })),
                &vars,
                &labels
            )
            .unwrap()["labels"],
            Value::Null
        );
        // A number where the tool wants one, and a tool that says nothing.
        let n = json!({ "properties": { "project_id": { "type": "integer" }, "name": {} } });
        assert_eq!(
            mcp_arguments(&n, &c(json!({ "project": "42" })), &vars, &labels).unwrap(),
            json!({ "project_id": 42, "name": "T" })
        );
        assert_eq!(
            mcp_arguments(&Value::Null, &c(json!({})), &vars, &labels).unwrap(),
            json!({})
        );
    }

    #[test]
    fn an_mcp_tool_says_what_it_created() {
        let c: ConnectorCfg = serde_json::from_value(
            json!({ "name": "c", "kind": "mcp", "server": "s", "tool": "t" }),
        )
        .unwrap();
        let text = |t: &str| json!({ "content": [{ "type": "text", "text": t }] });
        for (got, key, url) in [
            (text("{\"id\": \"10001\", \"key\": \"SEC-4\"}"), "SEC-4", ""),
            (
                json!({ "structuredContent": { "issue": { "number": 7, "html_url": "https://g.example/o/r/issues/7" } } }),
                "7",
                "https://g.example/o/r/issues/7",
            ),
            // An internal id is no use to people when the address says more.
            (
                text("{\"id\": \"998877\", \"url\": \"https://g.example/o/r/issues/8\"}"),
                "8",
                "https://g.example/o/r/issues/8",
            ),
            (
                text("Created ENG-5 (https://l.example/acme/issue/ENG-5/a-title)."),
                "ENG-5",
                "https://l.example/acme/issue/ENG-5/a-title",
            ),
            (text("Done."), "sent", ""),
        ] {
            assert_eq!(mcp_ticket(&got, &c).unwrap(), (key.into(), url.into()));
        }
        let own = ConnectorCfg {
            key_path: Some("/a/0/ref".into()),
            ..c.clone()
        };
        assert_eq!(
            mcp_ticket(&text("{\"key\": \"x\", \"a\": [{\"ref\": \"R-1\"}]}"), &own)
                .unwrap()
                .0,
            "R-1"
        );
        let refused =
            json!({ "isError": true, "content": [{ "type": "text", "text": "no such project" }] });
        assert_eq!(mcp_ticket(&refused, &c).unwrap_err(), "no such project");
    }

    /// Over HTTP, as a remote server does it: a session, an event stream, and
    /// one session for several tickets.
    #[tokio::test]
    async fn tickets_through_an_mcp_server() {
        if crate::deck::config::which("curl").is_none() {
            return;
        }
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        let log: std::sync::Arc<std::sync::Mutex<Vec<Value>>> = Default::default();
        let l2 = log.clone();
        let app = axum::Router::new().route("/mcp", axum::routing::post(move |h: HeaderMap, axum::Json(b): axum::Json<Value>| {
            let log = l2.clone();
            async move {
                let head = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let m = b["method"].as_str().unwrap().to_string();
                if head("authorization") != "Bearer k" || (m != "initialize" && (head("mcp-session-id") != "s1" || head("mcp-protocol-version") != "2025-03-26")) {
                    return (StatusCode::UNAUTHORIZED, "who are you?").into_response();
                }
                log.lock().unwrap().push(b.clone());
                let ok = |r: Value| json!({ "jsonrpc": "2.0", "id": b["id"], "result": r });
                match m.as_str() {
                    "initialize" => ([("mcp-session-id", "s1")], axum::Json(ok(json!({ "protocolVersion": "2025-03-26" })))).into_response(),
                    "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
                    // Two pages: the tool is on the second.
                    "tools/list" if b["params"]["cursor"].is_null() => axum::Json(ok(json!({ "tools": [{ "name": "search" }], "nextCursor": "p2" }))).into_response(),
                    "tools/list" => axum::Json(ok(json!({ "tools": [{ "name": "create_issue", "inputSchema": { "properties": { "title": { "type": "string" }, "description": { "type": "string" }, "team": { "type": "string" } }, "required": ["title", "team"] } }] }))).into_response(),
                    _ => ([("content-type", "text/event-stream")], format!("event: message\ndata: {}\n\n", ok(json!({ "content": [{ "type": "text", "text": "{\"identifier\":\"ENG-3\",\"url\":\"https://l.example/issue/ENG-3\"}" }] })))).into_response(),
                }
            }
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let c: ConnectorCfg = serde_json::from_value(
            json!({ "name": "c", "kind": "mcp", "server": "lin", "tool": "create_issue", "project": "ENG" }),
        )
        .unwrap();
        let tr = |c, key: &str| Tracker {
            cfg: c,
            token: String::new(),
            headers: Default::default(),
            server: Some(McpServer {
                url: url.clone(),
                headers: [("Authorization".to_string(), format!("Bearer {}", key))].into(),
                ..Default::default()
            }),
            session: Default::default(),
        };
        let t = NewTicket {
            title: "a \"title\"".into(),
            body: "line 1\nline 2".into(),
            severity: "high".into(),
            fingerprint: "0123456789ab".into(),
            ..Default::default()
        };
        let good = tr(&c, "k");
        for _ in 0..2 {
            let r = good.create(&t).await.unwrap();
            assert_eq!(
                (r.key.as_str(), r.url.as_str()),
                ("ENG-3", "https://l.example/issue/ENG-3")
            );
        }
        {
            let log = log.lock().unwrap();
            let count = |m: &str| log.iter().filter(|b| b["method"] == m).count();
            assert_eq!((count("initialize"), count("tools/call")), (1, 2));
            assert_eq!(
                log.last().unwrap()["params"],
                json!({ "name": "create_issue", "arguments": { "title": "a \"title\"", "description": "line 1\nline 2", "team": "ENG" } })
            );
        }
        // It can neither be searched nor asked.
        assert!(good.find("0123456789ab").await.unwrap().is_none());
        assert!(good.status("ENG-3").await.is_err());
        let e = tr(&c, "wrong").create(&t).await.unwrap_err();
        assert!(e.contains("'lin'") && e.contains("401"), "{}", e);
        let other = ConnectorCfg {
            tool: Some("make_issue".into()),
            ..c.clone()
        };
        let e = tr(&other, "k").create(&t).await.unwrap_err();
        assert!(e.contains("only search, create_issue"), "{}", e);
        assert_eq!(
            log.lock()
                .unwrap()
                .iter()
                .filter(|b| b["method"] == "tools/call")
                .count(),
            2
        );
    }

    /// Creating, finding and following a ticket in each tracker.
    #[tokio::test]
    async fn tickets_in_every_tracker() {
        if crate::deck::config::which("curl").is_none() {
            return;
        }
        use axum::routing::{get, post};
        use axum::Json;
        let log: std::sync::Arc<std::sync::Mutex<Vec<Value>>> = Default::default();
        let keep = |l: &std::sync::Arc<std::sync::Mutex<Vec<Value>>>| {
            let l = l.clone();
            move |v: &Value| l.lock().unwrap().push(v.clone())
        };
        let (j, g, c, li) = (keep(&log), keep(&log), keep(&log), keep(&log));
        let app = axum::Router::new()
            // A project without a priority field refuses it by name.
            .route("/rest/api/3/issue", post(move |Json(b): Json<Value>| {
                j(&b);
                async move {
                    if b["fields"]["priority"].is_null() {
                        (axum::http::StatusCode::CREATED, Json(json!({ "key": "SEC-1" })))
                    } else {
                        (axum::http::StatusCode::BAD_REQUEST, Json(json!({ "errors": { "priority": "cannot be set" } })))
                    }
                }
            }))
            .route("/rest/api/3/search/jql", get(|| async { Json(json!({ "issues": [{ "key": "SEC-9", "fields": { "summary": "old", "status": { "name": "To Do" } } }] })) }))
            .route("/rest/api/3/issue/SEC-1", get(|| async { Json(json!({ "fields": { "summary": "s", "status": { "name": "Shipped", "statusCategory": { "key": "done" } } } })) }))
            .route("/repos/o/r/issues", post(move |Json(b): Json<Value>| {
                g(&b);
                async { Json(json!({ "number": 5, "html_url": "https://g.example/5", "state": "open" })) }
            }))
            .route("/search/issues", get(|| async { Json(json!({ "items": [] })) }))
            .route("/repos/o/r/issues/5", get(|| async { Json(json!({ "title": "t", "html_url": "javascript:x", "state": "closed" })) }))
            .route("/api/v2/list/L1/task", post(move |Json(b): Json<Value>| {
                c(&b);
                async { Json(json!({ "id": "86a", "url": "https://c.example/86a", "status": { "status": "to do" } })) }
            }).get(|| async { Json(json!({ "last_page": true, "tasks": [{ "id": "86z", "name": "n", "text_content": "x indra-fingerprint: 0123456789ab", "status": { "status": "open" } }] })) }))
            .route("/api/v2/task/86a", get(|| async { Json(json!({ "name": "n", "url": "", "status": { "status": "complete", "type": "closed" } })) }))
            .route("/graphql", post(move |Json(b): Json<Value>| {
                li(&b);
                let q = b["query"].as_str().unwrap().to_string();
                async move {
                    Json(json!({ "data": if q.contains("teams(") {
                        json!({ "teams": { "nodes": [{ "id": "team-1" }] } })
                    } else if q.contains("issueCreate") {
                        json!({ "issueCreate": { "success": true, "issue": { "identifier": "ENG-7", "url": "https://l.example/7", "state": { "name": "Todo" } } } })
                    } else if q.contains("issues(") {
                        json!({ "issues": { "nodes": [] } })
                    } else {
                        json!({ "issue": { "title": "t", "url": "", "state": { "name": "Done", "type": "completed" } } })
                    } }))
                }
            }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let t = NewTicket {
            title: "[HIGH] sqli: x".into(),
            body: "**Where:** a.py".into(),
            severity: "high".into(),
            labels: vec!["security".into(), "two words".into(), "security".into()],
            fingerprint: "0123456789ab".into(),
            ..Default::default()
        };
        for (kind, project, key, state, found) in [
            ("jira", "SEC", "SEC-1", "Shipped", Some("SEC-9")),
            ("github", "o/r", "5", "closed", None),
            ("clickup", "L1", "86a", "complete", Some("86z")),
            ("linear", "ENG", "ENG-7", "Done", None),
        ] {
            let c = cfg(kind, &url, project, None);
            let tr = Tracker {
                cfg: &c,
                token: "k".into(),
                headers: Default::default(),
                server: None,
                session: Default::default(),
            };
            assert_eq!(tr.create(&t).await.unwrap().key, key, "{}", kind);
            let (r, done) = tr.status(key).await.unwrap();
            assert_eq!((r.state.as_str(), done), (state, true), "{}", kind);
            assert!(!r.url.starts_with("javascript"), "{}", kind);
            let f = tr.find("0123456789ab").await.unwrap();
            assert_eq!(f.map(|r| r.key).as_deref(), found, "{}", kind);
            assert!(tr.find("x\" OR 1").await.is_err());
        }
        let log = log.lock().unwrap();
        // Jira: once with the priority, once without.
        assert_eq!(log[0]["fields"]["priority"]["name"], "High");
        assert!(log[1]["fields"]["priority"].is_null());
        assert_eq!(
            log[1]["fields"]["labels"],
            json!(["security", "two-words", "indra-fp-0123456789ab"])
        );
        assert_eq!(log[2]["body"], "**Where:** a.py");
        assert_eq!(log[3]["priority"], 2);
        assert!(log
            .iter()
            .any(|b| b["variables"]["input"]["teamId"] == "team-1"));
    }

    #[test]
    fn helpers() {
        assert_eq!(base64(b"me@x.com:tok"), "bWVAeC5jb206dG9r");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(encode("a b\"=&"), "a%20b%22%3D%26");
        assert_eq!(quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        let doc = json!({ "type": "doc", "content": [
            { "type": "paragraph", "content": [{ "type": "text", "text": "Fix " }, { "type": "text", "text": "login" }] },
            { "type": "paragraph", "content": [{ "type": "text", "text": "in auth/" }] }] });
        assert_eq!(adf_text(&doc), "Fix login\nin auth/");
        assert_eq!(adf_text(&adf("one\n\ntwo")), "one\ntwo");
    }
}
