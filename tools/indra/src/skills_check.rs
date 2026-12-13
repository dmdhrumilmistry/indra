//! `indra skills check` and `indra skills lint`.
//!
//! A skill that writes a report declares its rules in an `output-check`
//! fenced block of its SKILL.md. `check` applies those rules to the file the
//! model produced and names what is missing, so a small model can fix exactly
//! that. `lint` checks the skills themselves. The rule language is specified in
//! plugins/indra/references/skill-style.md.

use clap::Args;
use regex::Regex;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Args)]
#[command(
    override_usage = "indra skills check [OPTIONS] <SKILL> <FILE>\n       indra skills check [OPTIONS] --list <SKILL>",
    about = "Apply a skill's output-check rules to a file, and say what is missing",
    long_about = "Read the `output-check` rules from a skill's SKILL.md and apply them to FILE.\n\n\
SKILL is a path to a SKILL.md (or its folder), or a skill name. A name is looked up in order in: \
--skills-dir, $CLAUDE_PLUGIN_ROOT/skills, ./plugins/indra/skills, ./skills, ~/.claude/skills, \
~/.agents/skills, and every `skills` folder up to six levels below ~/.claude/plugins (the copy whose SKILL.md is newest wins, then the greatest path).\n\n\
A skill with several output files names each block (a fence tagged `output-check plan`); select one \
with SKILL:plan.\n\n\
Rules (one per line in the block):\n  \
heading: <text>      a line equals <text> (leading # marks included)\n  \
nonempty: <heading>  that heading exists with at least one non-blank line under it\n  \
table: <heading>     that section holds a Markdown table with at least one data row\n  \
line: <regex>        at least one line matches\n  \
forbid: <regex>      no line matches\n  \
min-words: N         the file has at least N words\n\n\
Output: one line per failed rule, `<file>: error: <what is missing>`, then a summary. Exit 1 on any \
failure. `--list` prints the blocks and rules a skill declares instead of checking a file."
)]
pub struct CheckArgs {
    /// A SKILL.md path or a skill name, optionally followed by :BLOCK (SKILL:plan)
    skill: String,
    /// The file to check (required unless --list is given)
    #[arg(required_unless_present = "list")]
    file: Option<PathBuf>,
    /// Look skill names up here first
    #[arg(long)]
    skills_dir: Option<PathBuf>,
    /// Print the blocks and rules the skill declares, then stop
    #[arg(long)]
    list: bool,
    /// Print {file, skill, block, rules, passed, failures} as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
#[command(
    about = "Check every SKILL.md: frontmatter, name, output-check rules, ASCII only",
    long_about = "For every SKILL.md under DIR (default plugins/indra/skills) report: unparseable \
frontmatter, a missing `name` or `description`, a `name` that differs from its folder, any \
output-check block with an unknown rule or a regex that does not compile, and non-ASCII characters \
(with line numbers). Exit 1 on any problem."
)]
pub struct LintArgs {
    /// The folder to scan (default: plugins/indra/skills of this repository)
    pub dir: Option<PathBuf>,
}

// ------------------------------------------------------------ rule language

#[derive(Debug)]
pub enum Kind {
    Heading(String),
    Nonempty(String),
    Table(String),
    Line(Regex),
    Forbid(Regex),
    MinWords(usize),
}

#[derive(Debug)]
pub struct Rule {
    pub raw: String,
    pub kind: Kind,
}

#[derive(Debug, Clone)]
pub struct Block {
    /// "" for the unnamed block.
    pub name: String,
    pub start_line: usize,
    /// (line number in the SKILL.md, text)
    pub lines: Vec<(usize, String)>,
}

fn fence_len(line: &str) -> usize {
    line.chars().take_while(|c| *c == '`').count()
}

/// Every `output-check` fenced block of a SKILL.md. Fences nested inside other
/// fences are ignored (a skill may show an example block inside a longer fence).
pub fn parse_blocks(text: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut open: Option<(usize, Option<Block>)> = None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let t = line.trim_end();
        match &mut open {
            None => {
                let len = fence_len(t);
                if len >= 3 {
                    let info = t[len..].trim();
                    let block = if info == "output-check" || info.starts_with("output-check ") {
                        Some(Block {
                            name: info["output-check".len()..].trim().to_string(),
                            start_line: n,
                            lines: Vec::new(),
                        })
                    } else {
                        None
                    };
                    open = Some((len, block));
                }
            }
            Some((len, block)) => {
                let l = fence_len(t);
                if l >= *len && t[l..].trim().is_empty() {
                    if let Some(b) = block.take() {
                        blocks.push(b);
                    }
                    open = None;
                } else if let Some(b) = block {
                    b.lines.push((n, t.to_string()));
                }
            }
        }
    }
    // An unclosed output-check block still counts.
    if let Some((_, Some(b))) = open {
        blocks.push(b);
    }
    blocks
}

pub const RULE_NAMES: &str = "heading, nonempty, table, line, forbid, min-words";

/// Compile a block's lines into rules; every problem names its rule line.
pub fn compile(block: &Block) -> Result<Vec<Rule>, Vec<(usize, String)>> {
    let mut rules = Vec::new();
    let mut errs = Vec::new();
    for (n, raw) in &block.lines {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((key, arg)) = t.split_once(':') else {
            errs.push((*n, format!("rule line '{t}' has no ':' : write '<rule>: <argument>' where <rule> is one of {RULE_NAMES}")));
            continue;
        };
        let (key, arg) = (key.trim(), arg.trim());
        if arg.is_empty() && key != "min-words" {
            errs.push((
                *n,
                format!("rule '{key}' has no argument: write '{key}: <value>'"),
            ));
            continue;
        }
        let kind = match key {
            "heading" => Kind::Heading(arg.to_string()),
            "nonempty" => Kind::Nonempty(arg.to_string()),
            "table" => Kind::Table(arg.to_string()),
            "line" | "forbid" => match Regex::new(arg) {
                Ok(r) if key == "line" => Kind::Line(r),
                Ok(r) => Kind::Forbid(r),
                Err(e) => {
                    errs.push((
                        *n,
                        format!(
                            "the regex in '{t}' does not compile: {}",
                            e.to_string()
                                .lines()
                                .last()
                                .unwrap_or("invalid regex")
                                .trim()
                        ),
                    ));
                    continue;
                }
            },
            "min-words" => match arg.parse::<usize>() {
                Ok(v) => Kind::MinWords(v),
                Err(_) => {
                    errs.push((*n, format!("'min-words' needs a whole number, found '{arg}': write 'min-words: 120'")));
                    continue;
                }
            },
            other => {
                errs.push((
                    *n,
                    format!("unknown rule '{other}' in '{t}': the rules are {RULE_NAMES}"),
                ));
                continue;
            }
        };
        rules.push(Rule {
            raw: t.to_string(),
            kind,
        });
    }
    if errs.is_empty() && rules.is_empty() {
        errs.push((
            block.start_line,
            "the block has no rules: add lines such as 'heading: ## Summary'".to_string(),
        ));
    }
    if errs.is_empty() {
        Ok(rules)
    } else {
        Err(errs)
    }
}

/// The level of a Markdown heading line (`## x` is 2), or None.
fn heading_level(line: &str) -> Option<usize> {
    let t = line.trim_end();
    let n = t.chars().take_while(|c| *c == '#').count();
    if (1..=6).contains(&n) && (t.len() == n || t[n..].starts_with(' ')) {
        Some(n)
    } else {
        None
    }
}

/// The lines under the first line equal to `heading`, up to the next heading of
/// the same or a higher level. None when the heading is absent.
fn section<'a>(lines: &[&'a str], heading: &str) -> Option<Vec<&'a str>> {
    let want = heading.trim();
    let start = lines.iter().position(|l| l.trim_end() == want)?;
    let level = heading_level(want).unwrap_or(0);
    let mut out = Vec::new();
    for l in &lines[start + 1..] {
        if let Some(h) = heading_level(l) {
            if level == 0 || h <= level {
                break;
            }
        }
        out.push(*l);
    }
    Some(out)
}

fn is_separator(l: &str) -> bool {
    let t = l.trim();
    t.contains('|')
        && t.contains('-')
        && t.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

fn has_table(sec: &[&str]) -> bool {
    for i in 1..sec.len() {
        if is_separator(sec[i]) && sec[i - 1].contains('|') && !is_separator(sec[i - 1]) {
            return sec[i + 1..].iter().any(|r| {
                r.contains('|')
                    && !is_separator(r)
                    && r.chars().any(|c| !matches!(c, '|' | ' ' | '\t'))
            });
        }
    }
    false
}

/// Apply the rules to `text`; one message per failed rule.
pub fn apply(rules: &[Rule], text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for r in rules {
        let rule = &r.raw;
        match &r.kind {
            Kind::Heading(h) => {
                if !lines.iter().any(|l| l.trim_end() == h.trim()) {
                    out.push(format!("missing the heading line \"{h}\": add it exactly as written, on a line of its own (rule: {rule})"));
                }
            }
            Kind::Nonempty(h) => match section(&lines, h) {
                None => out.push(format!("missing the heading line \"{h}\": add it, then write under it (rule: {rule})")),
                Some(s) if s.iter().all(|l| l.trim().is_empty()) => out.push(format!("the section \"{h}\" is empty: write at least one line under it, before the next heading (rule: {rule})")),
                Some(_) => {}
            },
            Kind::Table(h) => match section(&lines, h) {
                None => out.push(format!("missing the heading line \"{h}\": add it, then a Markdown table under it (rule: {rule})")),
                Some(s) if !has_table(&s) => out.push(format!("the section \"{h}\" has no Markdown table with a data row: write a header row, a separator row like |---|---|, then at least one row (rule: {rule})")),
                Some(_) => {}
            },
            Kind::Line(re) => {
                if !lines.iter().any(|l| re.is_match(l)) {
                    out.push(format!("no line matches /{}/: add a line of that shape (rule: {rule})", re.as_str()));
                }
            }
            Kind::Forbid(re) => {
                let hits: Vec<(usize, &&str)> = lines
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| re.is_match(l))
                    .collect();
                if !hits.is_empty() {
                    let shown: Vec<String> = hits
                        .iter()
                        .take(3)
                        .map(|(i, l)| format!("line {}: \"{}\"", i + 1, crate::findings::clip(l, 60)))
                        .collect();
                    out.push(format!("{} line(s) match the forbidden pattern /{}/ ({}): remove or rewrite them (rule: {rule})", hits.len(), re.as_str(), shown.join("; ")));
                }
            }
            Kind::MinWords(n) => {
                let w = text.split_whitespace().count();
                if w < *n {
                    out.push(format!("the file has {w} word(s), at least {n} are required: write more detail (rule: {rule})"));
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------ skill lookup

/// Where a skill name is looked for.
pub struct Lookup {
    pub skills_dir: Option<PathBuf>,
    /// The folder in `INDRA_SKILLS_DIR`.
    pub env_dir: Option<PathBuf>,
    pub plugin_root: Option<PathBuf>,
    pub cwd: PathBuf,
    pub home: Option<PathBuf>,
    /// The running executable (a binary built inside a checkout).
    pub exe: Option<PathBuf>,
}

impl Lookup {
    pub fn from_env(skills_dir: Option<PathBuf>) -> Lookup {
        let var = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        Lookup {
            skills_dir,
            env_dir: var("INDRA_SKILLS_DIR"),
            plugin_root: var("CLAUDE_PLUGIN_ROOT"),
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            home: crate::paths::home(),
            exe: std::env::current_exe().ok(),
        }
    }

    /// The skills folders to search for `name`, in order.
    pub fn dirs(&self, name: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = Vec::new();
        if let Some(d) = &self.skills_dir {
            v.push(d.clone());
        }
        if let Some(d) = &self.env_dir {
            v.push(d.clone());
        }
        if let Some(r) = &self.plugin_root {
            v.push(r.join("skills"));
        }
        v.push(self.cwd.join("plugins").join("indra").join("skills"));
        v.push(self.cwd.join("skills"));
        if let Some(h) = &self.home {
            v.push(h.join(".claude").join("skills"));
            v.push(h.join(".agents").join("skills"));
        }
        // Every ancestor of the current folder (a subfolder of a checkout).
        for anc in self.cwd.ancestors().skip(1) {
            let plug = anc.join("plugins").join("indra").join("skills");
            if plug.is_dir() {
                v.push(plug);
            }
            let sk = anc.join("skills");
            if sk.join(name).join("SKILL.md").is_file() {
                v.push(sk);
            }
        }
        // Ancestors of the executable (a binary built inside a checkout).
        if let Some(exe) = &self.exe {
            for anc in exe.ancestors().skip(1) {
                let plug = anc.join("plugins").join("indra").join("skills");
                if plug.is_dir() {
                    v.push(plug);
                }
            }
        }
        if let Some(h) = &self.home {
            // Listed greatest path first; find_skill prefers the newest SKILL.md among them.
            let mut pd = plugin_skill_dirs(&h.join(".claude").join("plugins"));
            pd.reverse();
            v.extend(pd);
        }
        let mut seen = Vec::new();
        v.retain(|p| {
            if seen.contains(p) {
                false
            } else {
                seen.push(p.clone());
                true
            }
        });
        v
    }

    /// A folder for the "not found" message: the home folder as `~`.
    fn short(&self, p: &Path) -> String {
        if let Some(h) = &self.home {
            if let Ok(rest) = p.strip_prefix(h) {
                let rest = rest.display().to_string();
                return if rest.is_empty() {
                    "~".to_string()
                } else {
                    format!("~/{}", rest.replace('\\', "/"))
                };
            }
        }
        p.display().to_string()
    }
}

/// Every folder named `skills` up to six levels below `root`: a bounded walk
/// (at most 2000 folders visited, symlinks not followed).
fn plugin_skill_dirs(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut budget = 2000usize;
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, budget: &mut usize) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut subs: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|e| e.path())
            .collect();
        subs.sort();
        for p in subs {
            if *budget == 0 {
                return;
            }
            *budget -= 1;
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name == ".git" || name == "node_modules" {
                continue;
            }
            if name == "skills" {
                out.push(p);
                continue;
            }
            if depth < 6 {
                walk(&p, depth + 1, out, budget);
            }
        }
    }
    walk(root, 1, &mut out, &mut budget);
    out
}

/// Split `SKILL[:BLOCK]`. A drive letter (`C:\x`) is not a block separator.
pub fn split_spec(spec: &str) -> (&str, Option<&str>) {
    if let Some((a, b)) = spec.rsplit_once(':') {
        let ok = !b.is_empty()
            && b.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && !a.is_empty();
        if ok {
            return (a, Some(b));
        }
    }
    (spec, None)
}

/// The SKILL.md for `skill`: a path, or a name looked up in `lk.dirs(name)`.
pub fn find_skill(skill: &str, lk: &Lookup) -> Result<PathBuf, String> {
    let as_path = Path::new(skill);
    let pathlike = skill.contains('/') || skill.contains('\\') || skill.ends_with(".md");
    if pathlike || as_path.is_file() {
        if as_path.is_file() {
            return Ok(as_path.to_path_buf());
        }
        let inner = as_path.join("SKILL.md");
        if inner.is_file() {
            return Ok(inner);
        }
        return Err(format!(
            "skill not found: no file or folder with a SKILL.md at '{skill}'"
        ));
    }
    let dirs = lk.dirs(skill);
    let plugins = lk.home.as_ref().map(|h| h.join(".claude").join("plugins"));
    let under = |p: &Path| plugins.as_ref().map(|r| p.starts_with(r)).unwrap_or(false);
    let found: Vec<PathBuf> = dirs
        .iter()
        .map(|d| d.join(skill).join("SKILL.md"))
        .filter(|p| p.is_file())
        .collect();
    if let Some(p) = found.first() {
        if !under(p) {
            return Ok(p.clone());
        }
        // Only plugin copies: the one whose SKILL.md was modified last (a
        // newer cached version beats an old copy at a shallower path); a tie
        // goes to the greatest path.
        let best = found
            .iter()
            .max_by_key(|x| {
                let t = std::fs::metadata(x)
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                (t, (*x).clone())
            })
            .unwrap_or(p);
        if found.len() > 1 {
            eprintln!(
                "indra: several plugin copies of '{skill}' found; using {}",
                best.display()
            );
        }
        return Ok(best.clone());
    }
    let mut msg = format!("skill not found: no '{skill}/SKILL.md' in any of these folders:");
    for d in dirs.iter().take(12) {
        msg.push_str(&format!("\n  {}", lk.short(d)));
    }
    if dirs.len() > 12 {
        msg.push_str(&format!("\n  ... and {} more", dirs.len() - 12));
    }
    msg.push_str("\npass a path to a SKILL.md, or --skills-dir <folder holding the skill folders>");
    Err(msg)
}

fn block_names(blocks: &[Block]) -> String {
    let v: Vec<String> = blocks
        .iter()
        .map(|b| {
            if b.name.is_empty() {
                "(unnamed)".to_string()
            } else {
                b.name.clone()
            }
        })
        .collect();
    v.join(", ")
}

/// The block selected by `want` (None: the unnamed one).
fn pick<'a>(blocks: &'a [Block], want: Option<&str>, skill: &Path) -> Result<&'a Block, String> {
    let p = skill.display();
    if blocks.is_empty() {
        return Err(format!("{p}: no output-check block: add a fenced block tagged ```output-check with rules such as 'heading: ## Summary'"));
    }
    match want {
        Some(w) => blocks.iter().find(|b| b.name == w).ok_or_else(|| {
            format!("{p}: no output-check block named '{w}'; blocks found: {}", block_names(blocks))
        }),
        None => blocks.iter().find(|b| b.name.is_empty()).ok_or_else(|| {
            format!("{p}: every output-check block is named; blocks found: {}. Select one with SKILL:<name>", block_names(blocks))
        }),
    }
}

// ------------------------------------------------------------ check

pub struct Outcome {
    pub skill: PathBuf,
    pub block: String,
    pub rules: usize,
    pub failures: Vec<String>,
}

/// Run a check. `Err` holds lines to print as errors (skill, block or rule problems).
pub fn check_file(skill_spec: &str, file: &Path, lk: &Lookup) -> Result<Outcome, Vec<String>> {
    let (name, block) = split_spec(skill_spec);
    let path = find_skill(name, lk).map_err(|e| vec![e])?;
    let text = std::fs::read(&path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| vec![format!("{}: cannot read the skill: {e}", path.display())])?;
    let blocks = parse_blocks(&text);
    let b = pick(&blocks, block, &path).map_err(|e| vec![e])?;
    let rules = compile(b).map_err(|errs| {
        errs.into_iter()
            .map(|(n, m)| format!("{}:{n}: error: {m}", path.display()))
            .collect::<Vec<_>>()
    })?;
    let body = std::fs::read(file)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| {
            vec![format!(
                "{}: error: cannot read the file: {e}",
                file.display()
            )]
        })?;
    Ok(Outcome {
        skill: path,
        block: b.name.clone(),
        rules: rules.len(),
        failures: apply(&rules, &body),
    })
}

fn list_blocks(skill_spec: &str, lk: &Lookup) -> Result<Vec<String>, Vec<String>> {
    let (name, block) = split_spec(skill_spec);
    let path = find_skill(name, lk).map_err(|e| vec![e])?;
    let text = std::fs::read(&path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| vec![format!("{}: cannot read the skill: {e}", path.display())])?;
    let blocks = parse_blocks(&text);
    if blocks.is_empty() {
        return Err(vec![format!("{}: no output-check block", path.display())]);
    }
    let mut out = vec![format!("{}", path.display())];
    let mut any = false;
    for b in &blocks {
        if let Some(w) = block {
            if b.name != w {
                continue;
            }
        }
        any = true;
        let label = if b.name.is_empty() {
            "(unnamed)".to_string()
        } else {
            b.name.clone()
        };
        let rules: Vec<&(usize, String)> = b
            .lines
            .iter()
            .filter(|(_, l)| !l.trim().is_empty() && !l.trim().starts_with('#'))
            .collect();
        out.push(format!(
            "block {label} (line {}, {} rule(s)):",
            b.start_line,
            rules.len()
        ));
        for (_, l) in rules {
            out.push(format!("  {}", l.trim()));
        }
    }
    if !any {
        return Err(vec![format!(
            "{}: no output-check block named '{}'; blocks found: {}",
            path.display(),
            block.unwrap_or(""),
            block_names(&blocks)
        )]);
    }
    Ok(out)
}

pub fn run_check(a: CheckArgs) -> Result<ExitCode, String> {
    let lk = Lookup::from_env(a.skills_dir.clone());
    if a.list {
        return Ok(match list_blocks(&a.skill, &lk) {
            Ok(lines) => {
                for l in lines {
                    println!("{l}");
                }
                ExitCode::SUCCESS
            }
            Err(es) => {
                for e in es {
                    eprintln!("error: {e}");
                }
                ExitCode::from(1)
            }
        });
    }
    let file = a.file.clone().ok_or("give the FILE to check")?;
    let shown = file.display().to_string();
    match check_file(&a.skill, &file, &lk) {
        Err(es) => {
            if a.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"file": shown, "passed": false, "errors": es})
                    )
                    .unwrap_or_default()
                );
            } else {
                for e in es {
                    eprintln!("error: {e}");
                }
            }
            Ok(ExitCode::from(1))
        }
        Ok(o) => {
            let n = o.failures.len();
            if a.json {
                let v: Value = json!({"file": shown, "skill": o.skill.display().to_string(), "block": o.block,
                    "rules": o.rules, "passed": n == 0, "failures": o.failures});
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            } else if n == 0 {
                println!("{shown}: passes {} rule(s)", o.rules);
            } else {
                for f in &o.failures {
                    println!("{shown}: error: {f}");
                }
                println!("{n} of {} rule(s) failed", o.rules);
            }
            Ok(if n == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

// ------------------------------------------------------------ lint

fn frontmatter(text: &str) -> Result<(usize, String), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return Err("the file must start with a line '---' that opens the frontmatter".into());
    }
    let mut body = Vec::new();
    for (i, l) in lines.enumerate() {
        if l.trim_end() == "---" {
            return Ok((i + 2, body.join("\n")));
        }
        body.push(l);
    }
    Err("the frontmatter is not closed: add a line '---' after the last field".into())
}

/// Every SKILL.md under `dir`, sorted by path (what `lint` checks).
pub(crate) fn skill_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut v: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    v.sort();
    for p in v {
        if p.is_dir() {
            skill_files(&p, out);
        } else if p.file_name().map(|n| n == "SKILL.md").unwrap_or(false) {
            out.push(p);
        }
    }
}

fn char_hint(c: char) -> &'static str {
    match c {
        '\u{2014}' => " (em dash: use ' - ')",
        '\u{2013}' => " (en dash: use '-')",
        '\u{2018}' | '\u{2019}' => " (curly quote: use ')",
        '\u{201c}' | '\u{201d}' => " (curly quote: use \")",
        '\u{2026}' => " (ellipsis: use ...)",
        _ => "",
    }
}

/// Problems of one SKILL.md: (line number or 0, message).
pub fn lint_text(text: &str, folder: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    match frontmatter(text) {
        Err(e) => out.push((1, format!("unparseable frontmatter: {e}"))),
        Ok((_, fm)) => match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&fm) {
            Err(e) => out.push((1, format!("unparseable frontmatter: {e}: quote any value that contains a colon, for example description: \"...\""))),
            Ok(v) => {
                let map = v.as_mapping();
                let get = |k: &str| {
                    map.and_then(|m| m.get(serde_yaml_ng::Value::String(k.to_string())))
                        .and_then(|x| x.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                };
                if map.is_none() {
                    out.push((1, "the frontmatter must be 'key: value' lines".into()));
                }
                match get("name") {
                    None => out.push((1, "frontmatter has no 'name': add 'name: <folder name>'".into())),
                    Some(n) if n != folder => out.push((1, format!("name '{n}' differs from its folder '{folder}': make them the same"))),
                    Some(_) => {}
                }
                if get("description").is_none() {
                    out.push((1, "frontmatter has no 'description': add one sentence that includes \"Use when ...\"".into()));
                }
            }
        },
    }
    for b in parse_blocks(text) {
        let label = if b.name.is_empty() {
            "(unnamed)".to_string()
        } else {
            b.name.clone()
        };
        if let Err(errs) = compile(&b) {
            for (n, m) in errs {
                out.push((n, format!("output-check block {label}: {m}")));
            }
        }
    }
    for (i, l) in text.lines().enumerate() {
        let mut seen: Vec<char> = Vec::new();
        for c in l.chars().filter(|c| !c.is_ascii()) {
            if !seen.contains(&c) {
                seen.push(c);
            }
        }
        if !seen.is_empty() {
            let d: Vec<String> = seen
                .iter()
                .map(|c| format!("U+{:04X}{}", *c as u32, char_hint(*c)))
                .collect();
            out.push((
                i + 1,
                format!(
                    "non-ASCII character {}: replace with plain ASCII",
                    d.join(", ")
                ),
            ));
        }
    }
    out.sort_by_key(|(n, _)| *n);
    out
}

pub fn lint_dir(dir: &Path) -> (usize, Vec<String>) {
    let mut files = Vec::new();
    skill_files(dir, &mut files);
    let mut problems = Vec::new();
    for f in &files {
        let abs = f.canonicalize().unwrap_or_else(|_| f.clone());
        let folder = abs
            .parent()
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match std::fs::read(f) {
            Err(e) => problems.push(format!("{}: error: cannot read: {e}", f.display())),
            Ok(b) => {
                for (n, m) in lint_text(&String::from_utf8_lossy(&b), &folder) {
                    problems.push(format!("{}:{n}: error: {m}", f.display()));
                }
            }
        }
    }
    (files.len(), problems)
}

pub fn run_lint(a: LintArgs, repo: Option<PathBuf>) -> Result<ExitCode, String> {
    let dir = match a.dir {
        Some(d) => d,
        None => {
            let here = PathBuf::from("plugins").join("indra").join("skills");
            if here.is_dir() {
                here
            } else {
                let r = match repo {
                    Some(r) => r,
                    None => std::env::current_dir()
                        .ok()
                        .and_then(|c| crate::skills::find_repo(&c))
                        .ok_or("no plugins/indra/skills here or above: pass DIR")?,
                };
                r.join("plugins").join("indra").join("skills")
            }
        }
    };
    if !dir.is_dir() {
        return Err(format!("{} is not a folder", dir.display()));
    }
    let (n, problems) = lint_dir(&dir);
    if n == 0 {
        return Err(format!("no SKILL.md found under {}", dir.display()));
    }
    if problems.is_empty() {
        println!("{n} skill(s) ok");
        return Ok(ExitCode::SUCCESS);
    }
    for p in &problems {
        println!("{p}");
    }
    println!("{} problem(s) in {n} skill(s)", problems.len());
    Ok(ExitCode::from(1))
}

#[cfg(test)]
mod tests {
    #[test]
    fn file_is_required_unless_list_and_the_usage_says_so() {
        use clap::{Args, Command};
        let cmd = || CheckArgs::augment_args(Command::new("check"));
        let e = cmd()
            .try_get_matches_from(["check", "some-skill"])
            .unwrap_err();
        let text = e.to_string();
        assert!(text.contains("<FILE>"), "{text}");
        assert!(text.contains("<SKILL> <FILE>"), "{text}");
        assert!(!text.contains("[FILE]"), "{text}");
        assert!(cmd()
            .try_get_matches_from(["check", "some-skill", "--list"])
            .is_ok());
        assert!(cmd()
            .try_get_matches_from(["check", "some-skill", "out.md"])
            .is_ok());
        let help = cmd().render_help().to_string();
        let usage: Vec<&str> = help
            .lines()
            .filter(|l| l.contains("indra skills check"))
            .collect();
        assert_eq!(usage.len(), 2, "{help}");
        assert!(usage[0].ends_with("<SKILL> <FILE>"), "{help}");
        assert!(usage[1].ends_with("--list <SKILL>"), "{help}");
    }

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    struct Tmp(PathBuf);
    impl Tmp {
        fn new() -> Tmp {
            let p = std::env::temp_dir().join(format!(
                "indra-sc-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
        fn w(&self, rel: &str, text: &str) -> PathBuf {
            let p = self.0.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
            p
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn rules(body: &str) -> Vec<Rule> {
        let text = format!("```output-check\n{body}\n```\n");
        compile(&parse_blocks(&text)[0]).unwrap()
    }

    const GOOD: &str = "# Report\n\n## Summary\nAll fine here.\n\n## Timeline\n| time | event |\n|---|---|\n| 10:00 | login |\n\n## Queries\n\nOverall verdict: benign\n";

    #[test]
    fn heading_rule() {
        let r = rules("heading: ## Summary");
        assert!(apply(&r, GOOD).is_empty());
        let f = apply(&r, "## Summary text\n#Summary\n");
        assert_eq!(f.len(), 1);
        assert!(
            f[0].contains("missing the heading line \"## Summary\"")
                && f[0].contains("(rule: heading: ## Summary)")
        );
    }

    #[test]
    fn nonempty_rule() {
        let r = rules("nonempty: ## Summary");
        assert!(apply(&r, GOOD).is_empty());
        // Queries is blank until the next heading
        let r = rules("nonempty: ## Queries");
        assert!(apply(&r, "## Queries\n\n   \n## Next\ntext\n")[0].contains("is empty"));
        assert!(apply(&r, "## Other\n")[0].contains("missing the heading line"));
        // a lower-level heading inside counts as content; a same-level one ends the section
        assert!(apply(&r, "## Queries\n### Sub\n## Next\n").is_empty());
        assert!(!apply(&r, "## Queries\n## Next\nx\n").is_empty());
        // the last section runs to the end of the file
        assert!(apply(&r, "## Queries\nlast words\n").is_empty());
    }

    #[test]
    fn table_rule() {
        let r = rules("table: ## Timeline");
        assert!(apply(&r, GOOD).is_empty());
        let f = apply(&r, "## Timeline\n| time | event |\n|---|---|\n\n## Next\n| a | b |\n|---|---|\n| 1 | 2 |\n");
        assert!(f[0].contains("no Markdown table with a data row"), "{f:?}");
        let f = apply(&r, "## Timeline\njust prose\n");
        assert!(f[0].contains("no Markdown table"));
        assert!(apply(&r, "## Timeline\n| a |\n| :-- |\n| x |\n").is_empty());
        assert!(apply(&r, "## Other\n")[0].contains("missing the heading line"));
    }

    #[test]
    fn line_rule() {
        let r = rules("line: ^Overall verdict: (benign|suspicious|malicious)$");
        assert!(apply(&r, GOOD).is_empty());
        let f = apply(&r, "Overall verdict: maybe\n");
        assert!(f[0].contains("no line matches") && f[0].contains("(rule: line: ^Overall"));
    }

    #[test]
    fn forbid_rule() {
        let r = rules("forbid: TODO|FILL:|<[a-z _-]+>");
        assert!(apply(&r, GOOD).is_empty());
        let f = apply(&r, "ok\nTODO write this\nfine\nvalue <to fill>\n");
        assert_eq!(f.len(), 1);
        assert!(
            f[0].starts_with("2 line(s)") && f[0].contains("line 2") && f[0].contains("line 4"),
            "{f:?}"
        );
    }

    #[test]
    fn min_words_rule() {
        let r = rules("min-words: 5");
        assert!(apply(&r, "one two three four five").is_empty());
        let f = apply(&r, "one two");
        assert!(f[0].contains("2 word(s), at least 5"));
    }

    #[test]
    fn comment_lines_are_skipped() {
        let r = rules("# a comment\nheading: ## Summary\n  # indented comment");
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn compile_errors_name_the_rule_line() {
        let t = "intro\n```output-check\nheading: ## A\nbogus: x\nline: (unclosed\nmin-words: many\nforbid:\nnocolon\n```\n";
        let errs = compile(&parse_blocks(t)[0]).unwrap_err();
        assert_eq!(errs.len(), 5);
        assert_eq!(errs[0].0, 4);
        assert!(errs[0].1.contains("unknown rule 'bogus'"));
        assert_eq!(errs[1].0, 5);
        assert!(errs[1].1.contains("does not compile"));
        assert!(errs[2].1.contains("whole number"));
        assert!(errs[3].1.contains("no argument"));
        assert!(errs[4].1.contains("no ':'"));
        let empty = "```output-check\n\n```\n";
        assert!(compile(&parse_blocks(empty)[0]).is_err());
    }

    #[test]
    fn blocks_and_nested_fences() {
        let t = "text\n````\n```output-check\nheading: ## X\n```\n````\n```output-check plan\nheading: ## Plan\n```\n```output-check results\nline: ok\n```\n```python\nprint(1)\n```\n";
        let b = parse_blocks(t);
        assert_eq!(b.len(), 2, "{b:?}");
        assert_eq!(b[0].name, "plan");
        assert_eq!(b[1].name, "results");
        assert_eq!(b[0].lines, vec![(8, "heading: ## Plan".to_string())]);
    }

    #[test]
    fn spec_splitting() {
        assert_eq!(split_spec("sh-fix"), ("sh-fix", None));
        assert_eq!(split_spec("sh-fix:plan"), ("sh-fix", Some("plan")));
        assert_eq!(
            split_spec("C:\\skills\\x\\SKILL.md"),
            ("C:\\skills\\x\\SKILL.md", None)
        );
        assert_eq!(
            split_spec("/a/b/SKILL.md:plan"),
            ("/a/b/SKILL.md", Some("plan"))
        );
    }

    fn skill_text(blocks: &str) -> String {
        format!(
            "---\nname: demo\ndescription: \"Demo. Use when testing.\"\n---\n# Demo\n\n{blocks}\n"
        )
    }

    #[test]
    fn check_file_end_to_end_with_named_blocks() {
        let t = Tmp::new();
        let skills = t.0.join("skills");
        t.w(
            "skills/demo/SKILL.md",
            &skill_text("```output-check\nheading: ## Summary\n```\n\n```output-check plan\nheading: ## Plan\nmin-words: 5\n```\n"),
        );
        let ok = t.w("a.md", "## Summary\nx\n");
        let plan = t.w("b.md", "## Plan\none two three four\n");
        let lk = Lookup {
            skills_dir: Some(skills.clone()),
            env_dir: None,
            exe: None,
            plugin_root: None,
            cwd: t.0.clone(),
            home: None,
        };
        let o = check_file("demo", &ok, &lk).unwrap();
        assert_eq!((o.rules, o.failures.len(), o.block.as_str()), (1, 0, ""));
        let o = check_file("demo:plan", &plan, &lk).unwrap();
        assert_eq!(
            (o.rules, o.failures.len(), o.block.as_str()),
            (2, 0, "plan")
        );
        let o = check_file("demo:plan", &ok, &lk).unwrap();
        assert_eq!(o.failures.len(), 2);
        // unknown block lists the names
        let e = check_file("demo:nope", &ok, &lk).err().unwrap();
        assert!(
            e[0].contains("no output-check block named 'nope'") && e[0].contains("(unnamed), plan"),
            "{e:?}"
        );
        // a path works too
        let p = skills.join("demo").join("SKILL.md");
        assert!(check_file(&p.display().to_string(), &ok, &lk).is_ok());
        let p = skills.join("demo");
        assert!(check_file(&p.display().to_string(), &ok, &lk).is_ok());
        // unreadable file
        let e = check_file("demo", &t.0.join("missing.md"), &lk)
            .err()
            .unwrap();
        assert!(e[0].contains("cannot read the file"));
    }

    #[test]
    fn no_block_and_only_named_blocks() {
        let t = Tmp::new();
        t.w("skills/none/SKILL.md", &skill_text("no block here"));
        t.w(
            "skills/named/SKILL.md",
            &skill_text("```output-check a\nline: x\n```\n```output-check b\nline: y\n```"),
        );
        let f = t.w("f.md", "x");
        let lk = Lookup {
            skills_dir: Some(t.0.join("skills")),
            env_dir: None,
            exe: None,
            plugin_root: None,
            cwd: t.0.clone(),
            home: None,
        };
        let e = check_file("none", &f, &lk).err().unwrap();
        assert!(e[0].contains("no output-check block"));
        let e = check_file("named", &f, &lk).err().unwrap();
        assert!(e[0].contains("every output-check block is named") && e[0].contains("a, b"));
        let l = list_blocks("named", &lk).unwrap();
        assert!(
            l.iter().any(|x| x.starts_with("block a")) && l.iter().any(|x| x.trim() == "line: y")
        );
        let l = list_blocks("named:b", &lk).unwrap();
        assert!(!l.iter().any(|x| x.starts_with("block a")));
        assert!(list_blocks("none", &lk).is_err());
    }

    #[test]
    fn bad_rules_in_a_skill_are_reported_with_the_line() {
        let t = Tmp::new();
        t.w(
            "skills/bad/SKILL.md",
            &skill_text("```output-check\nwhat: ever\n```"),
        );
        let f = t.w("f.md", "x");
        let lk = Lookup {
            skills_dir: Some(t.0.join("skills")),
            env_dir: None,
            exe: None,
            plugin_root: None,
            cwd: t.0.clone(),
            home: None,
        };
        let e = check_file("bad", &f, &lk).err().unwrap();
        assert!(
            e[0].contains("SKILL.md:8: error: unknown rule 'what'"),
            "{e:?}"
        );
    }

    fn set_mtime(path: &Path, secs: u64) {
        let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    #[test]
    fn lookup_order_and_not_found_message() {
        let t = Tmp::new();
        let mk = |rel: &str, marker: &str| {
            t.w(
                &format!("{rel}/demo/SKILL.md"),
                &skill_text(&format!("```output-check\nline: {marker}\n```")),
            );
        };
        mk("given", "given");
        mk("root/skills", "plugin_root");
        mk("cwd/plugins/indra/skills", "cwd_plugins");
        mk("cwd/skills", "cwd_skills");
        mk("home/.claude/skills", "home_claude");
        mk("home/.agents/skills", "home_agents");
        mk("home/.claude/plugins/mk/plug/skills", "plugin_walk");
        mk(
            "home/.claude/plugins/cache/mk/plug/1.0.0/skills",
            "cache_old",
        );
        mk(
            "home/.claude/plugins/cache/mk/plug/1.2.0/skills",
            "cache_new",
        );
        mk("home/.claude/plugins/a/b/c/d/e/f/skills", "too_deep");
        let lk = Lookup {
            skills_dir: Some(t.0.join("given")),
            env_dir: None,
            exe: None,
            plugin_root: Some(t.0.join("root")),
            cwd: t.0.join("cwd"),
            home: Some(t.0.join("home")),
        };
        let marker = |lk: &Lookup| {
            let p = find_skill("demo", lk).unwrap();
            let b = parse_blocks(&std::fs::read_to_string(p).unwrap());
            b[0].lines[0].1.clone()
        };
        let mut lk = lk;
        assert_eq!(marker(&lk), "line: given");
        lk.skills_dir = None;
        assert_eq!(marker(&lk), "line: plugin_root");
        lk.plugin_root = None;
        assert_eq!(marker(&lk), "line: cwd_plugins");
        std::fs::remove_dir_all(t.0.join("cwd/plugins")).unwrap();
        assert_eq!(marker(&lk), "line: cwd_skills");
        std::fs::remove_dir_all(t.0.join("cwd/skills")).unwrap();
        assert_eq!(marker(&lk), "line: home_claude");
        std::fs::remove_dir_all(t.0.join("home/.claude/skills")).unwrap();
        assert_eq!(marker(&lk), "line: home_agents");
        std::fs::remove_dir_all(t.0.join("home/.agents/skills")).unwrap();
        // equal modification times: the greatest path wins (plugins/mk/... over
        // plugins/cache/..., then 1.2.0 over 1.0.0)
        let p = |rel: &str| {
            t.0.join("home/.claude/plugins")
                .join(rel)
                .join("demo/SKILL.md")
        };
        for rel in [
            "mk/plug/skills",
            "cache/mk/plug/1.0.0/skills",
            "cache/mk/plug/1.2.0/skills",
        ] {
            set_mtime(&p(rel), 1_000);
        }
        assert_eq!(marker(&lk), "line: plugin_walk");
        // the newest SKILL.md wins, wherever it is
        set_mtime(&p("cache/mk/plug/1.0.0/skills"), 3_000);
        set_mtime(&p("cache/mk/plug/1.2.0/skills"), 2_000);
        assert_eq!(marker(&lk), "line: cache_old");
        set_mtime(&p("cache/mk/plug/1.2.0/skills"), 4_000);
        assert_eq!(marker(&lk), "line: cache_new");
        std::fs::remove_dir_all(t.0.join("home/.claude/plugins/mk")).unwrap();
        assert_eq!(marker(&lk), "line: cache_new");
        std::fs::remove_dir_all(t.0.join("home/.claude/plugins/cache/mk/plug/1.2.0")).unwrap();
        assert_eq!(marker(&lk), "line: cache_old");
        std::fs::remove_dir_all(t.0.join("home/.claude/plugins/cache")).unwrap();
        // the 7-level-deep folder is out of the walk's bound
        let e = find_skill("demo", &lk).unwrap_err();
        assert!(
            e.starts_with("skill not found") && e.contains("cwd") && e.contains(".agents"),
            "{e}"
        );
        assert!(e.contains("--skills-dir"));
    }

    fn lk_in(t: &Tmp) -> Lookup {
        Lookup {
            skills_dir: None,
            env_dir: None,
            plugin_root: None,
            cwd: t.0.join("cwd"),
            home: Some(t.0.join("home")),
            exe: None,
        }
    }

    fn mk_skill(t: &Tmp, rel: &str, marker: &str) {
        t.w(
            &format!("{rel}/demo/SKILL.md"),
            &skill_text(&format!("```output-check\nline: {marker}\n```")),
        );
    }

    fn marker_of(lk: &Lookup) -> String {
        let p = find_skill("demo", lk).unwrap();
        let b = parse_blocks(&std::fs::read_to_string(p).unwrap());
        b[0].lines[0].1.clone()
    }

    #[test]
    fn env_folder_comes_right_after_skills_dir() {
        let t = Tmp::new();
        mk_skill(&t, "envdir", "env");
        mk_skill(&t, "root/skills", "root");
        mk_skill(&t, "cwd/skills", "cwd");
        std::fs::create_dir_all(t.0.join("cwd")).unwrap();
        let mut lk = lk_in(&t);
        lk.plugin_root = Some(t.0.join("root"));
        assert_eq!(marker_of(&lk), "line: root");
        lk.env_dir = Some(t.0.join("envdir"));
        assert_eq!(marker_of(&lk), "line: env");
        mk_skill(&t, "given", "given");
        lk.skills_dir = Some(t.0.join("given"));
        assert_eq!(marker_of(&lk), "line: given");
    }

    #[test]
    fn ancestors_of_the_current_folder_are_searched() {
        let t = Tmp::new();
        let mut lk = lk_in(&t);
        lk.cwd = t.0.join("repo/tools/sub");
        std::fs::create_dir_all(&lk.cwd).unwrap();
        mk_skill(&t, "repo/plugins/indra/skills", "ancestor_plugins");
        assert_eq!(marker_of(&lk), "line: ancestor_plugins");
        std::fs::remove_dir_all(t.0.join("repo/plugins")).unwrap();
        // a skills folder counts only when it holds the named skill
        std::fs::create_dir_all(t.0.join("repo/skills/other")).unwrap();
        assert!(find_skill("demo", &lk).is_err());
        mk_skill(&t, "repo/skills", "ancestor_skills");
        assert_eq!(marker_of(&lk), "line: ancestor_skills");
    }

    #[test]
    fn ancestors_of_the_executable_are_searched() {
        let t = Tmp::new();
        let mut lk = lk_in(&t);
        std::fs::create_dir_all(&lk.cwd).unwrap();
        lk.exe = Some(t.0.join("co/tools/indra/target/debug/indra"));
        mk_skill(&t, "co/plugins/indra/skills", "exe_checkout");
        assert_eq!(marker_of(&lk), "line: exe_checkout");
        // only plugins/indra/skills counts for the executable
        std::fs::remove_dir_all(t.0.join("co/plugins")).unwrap();
        mk_skill(&t, "co/skills", "exe_skills");
        assert!(find_skill("demo", &lk).is_err());
    }

    #[test]
    fn the_plugin_walk_is_bounded_and_skips_symlinks() {
        let t = Tmp::new();
        let lk = lk_in(&t);
        let plugins = t.0.join("home/.claude/plugins");
        mk_skill(&t, "home/.claude/plugins/m/p/skills", "walked");
        assert_eq!(marker_of(&lk), "line: walked");
        std::fs::remove_dir_all(t.0.join("home/.claude/plugins/m")).unwrap();
        // five levels below the plugins folder is inside the bound, seven is not
        mk_skill(&t, "home/.claude/plugins/a/b/c/d/skills", "depth5");
        assert_eq!(marker_of(&lk), "line: depth5");
        std::fs::remove_dir_all(plugins.join("a")).unwrap();
        // more than 2000 folders to visit before the skill: not found
        for i in 0..2100 {
            std::fs::create_dir_all(plugins.join(format!("a{i:05}"))).unwrap();
        }
        mk_skill(&t, "home/.claude/plugins/z/skills", "late");
        assert!(find_skill("demo", &lk).is_err());
        std::fs::remove_dir_all(plugins.join("z")).unwrap();
        // a symlinked folder is not followed
        #[cfg(unix)]
        {
            mk_skill(&t, "elsewhere/skills", "linked");
            std::os::unix::fs::symlink(t.0.join("elsewhere"), plugins.join("link")).unwrap();
            assert!(find_skill("demo", &lk).is_err());
        }
    }

    #[test]
    fn several_plugin_copies_newest_skill_md_wins() {
        let t = Tmp::new();
        let lk = lk_in(&t);
        mk_skill(&t, "home/.claude/plugins/m/one/skills", "old");
        mk_skill(&t, "home/.claude/plugins/m/two/skills", "new");
        let p = |rel: &str| {
            t.0.join("home/.claude/plugins/m")
                .join(rel)
                .join("demo/SKILL.md")
        };
        set_mtime(&p("one/skills"), 5_000);
        set_mtime(&p("two/skills"), 1_000);
        assert_eq!(marker_of(&lk), "line: old");
        set_mtime(&p("two/skills"), 9_000);
        assert_eq!(marker_of(&lk), "line: new");
    }

    #[test]
    fn not_found_lists_the_folders_shortened() {
        let t = Tmp::new();
        let lk = lk_in(&t);
        let e = find_skill("demo", &lk).unwrap_err();
        assert!(
            e.contains("~/.claude/skills") && e.contains("~/.agents/skills"),
            "{e}"
        );
        assert!(!e.contains(&t.0.join("home").display().to_string()), "{e}");
        for i in 0..20 {
            mk_skill(&t, &format!("home/.claude/plugins/p{i}/skills/x"), "m");
            std::fs::remove_file(
                t.0.join(format!("home/.claude/plugins/p{i}/skills/x/demo/SKILL.md")),
            )
            .unwrap();
        }
        let e = find_skill("demo", &lk).unwrap_err();
        assert!(e.contains("... and "), "{e}");
    }

    #[test]
    fn lint_finds_each_kind_of_problem() {
        let t = Tmp::new();
        t.w(
            "s/good/SKILL.md",
            &skill_text("```output-check\nheading: ## A\n```").replace("name: demo", "name: good"),
        );
        t.w("s/nofront/SKILL.md", "# no frontmatter\n");
        t.w("s/unclosed/SKILL.md", "---\nname: unclosed\n");
        t.w(
            "s/badyaml/SKILL.md",
            "---\nname: badyaml\ndescription: a: b: [c\n---\n",
        );
        t.w("s/noname/SKILL.md", "---\ndescription: x\n---\n");
        t.w("s/nodesc/SKILL.md", "---\nname: nodesc\n---\n");
        t.w(
            "s/folder/SKILL.md",
            "---\nname: other\ndescription: x\n---\n",
        );
        t.w(
            "s/rules/SKILL.md",
            &skill_text("```output-check\nline: (\nzzz: 1\n```")
                .replace("name: demo", "name: rules"),
        );
        t.w("s/ascii/SKILL.md", "---\nname: ascii\ndescription: x\n---\nA \u{2014} dash and \u{201c}quote\u{201d}\nplain\nellipsis\u{2026}\n");
        let (n, p) = lint_dir(&t.0.join("s"));
        assert_eq!(n, 8 + 1);
        // Windows prints these paths with backslashes.
        let all = p.join("\n").replace('\\', "/");
        for needle in [
            "nofront/SKILL.md:1: error: unparseable frontmatter: the file must start with",
            "unclosed/SKILL.md:1: error: unparseable frontmatter: the frontmatter is not closed",
            "badyaml/SKILL.md:1: error: unparseable frontmatter",
            "noname/SKILL.md:1: error: frontmatter has no 'name'",
            "nodesc/SKILL.md:1: error: frontmatter has no 'description'",
            "name 'other' differs from its folder 'folder'",
            "rules/SKILL.md:8: error: output-check block (unnamed): the regex in 'line: ('",
            "rules/SKILL.md:9: error: output-check block (unnamed): unknown rule 'zzz'",
            "ascii/SKILL.md:5: error: non-ASCII character U+2014 (em dash: use ' - '), U+201C (curly quote: use \")",
            "ascii/SKILL.md:7: error: non-ASCII character U+2026 (ellipsis: use ...)",
        ] {
            assert!(all.contains(needle), "missing {needle}\n{all}");
        }
        assert!(!all.contains("good/SKILL.md"), "{all}");
        let (n, p) = lint_dir(&t.0.join("s").join("good"));
        assert_eq!((n, p.len()), (1, 0));
    }

    #[test]
    fn the_repository_skills_lint_clean() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/indra/skills");
        if !dir.is_dir() {
            return;
        }
        let (n, p) = lint_dir(&dir);
        assert!(n > 0);
        assert!(p.is_empty(), "{p:#?}");
    }
}
