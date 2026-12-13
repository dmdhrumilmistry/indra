//! Parsers for dependency files. Each takes the file's text and the folder it
//! sits in (for a sibling manifest that says which packages are direct) and
//! returns packages with an empty `manifest` (the caller fills it in).
//!
//! The text is untrusted: nothing here executes or fetches anything.

use super::Package;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const NPM: &str = "npm";
pub const PYPI: &str = "PyPI";
pub const GO: &str = "Go";
pub const CRATES: &str = "crates.io";
pub const RUBYGEMS: &str = "RubyGems";
pub const PACKAGIST: &str = "Packagist";
pub const MAVEN: &str = "Maven";
pub const NUGET: &str = "NuGet";

fn pkg(eco: &str, name: &str, version: &str, direct: Option<bool>, dev: Option<bool>) -> Package {
    Package {
        ecosystem: eco.to_string(),
        name: name.to_string(),
        version: version.to_string(),
        direct,
        dev,
        manifest: String::new(),
    }
}

/// A version that names a registry release (starts with a digit), else empty.
fn registry_version(v: &str) -> &str {
    let v = v.trim();
    if v.starts_with(|c: char| c.is_ascii_digit()) {
        v
    } else {
        ""
    }
}

fn json(text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("not valid JSON: {}", e))
}

fn sibling_json(dir: &Path, name: &str) -> Option<Value> {
    let t = std::fs::read(dir.join(name)).ok()?;
    if t.len() > 16 * 1024 * 1024 {
        return None;
    }
    serde_json::from_slice(&t).ok()
}

fn obj_map(v: &Value, key: &str) -> BTreeMap<String, String> {
    v.get(key)
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, x)| (k.clone(), x.as_str().unwrap_or("").to_string()))
                .collect()
        })
        .unwrap_or_default()
}

struct PkgJson {
    deps: BTreeMap<String, String>,
    dev: BTreeMap<String, String>,
}

fn package_json(dir: &Path) -> Option<PkgJson> {
    let v = sibling_json(dir, "package.json")?;
    let mut deps = obj_map(&v, "dependencies");
    deps.extend(obj_map(&v, "optionalDependencies"));
    Some(PkgJson {
        deps,
        dev: obj_map(&v, "devDependencies"),
    })
}

// ---- npm -------------------------------------------------------------------------------------

pub fn package_lock(text: &str, dir: &Path) -> Result<Vec<Package>, String> {
    let v = json(text)?;
    let mut out = Vec::new();
    if let Some(pk) = v.get("packages").and_then(Value::as_object) {
        // lockfile v2 and v3: the root entry lists what the project asks for.
        let root = pk.get("");
        let mut direct: BTreeSet<String> = BTreeSet::new();
        if let Some(r) = root {
            for k in [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ] {
                direct.extend(obj_map(r, k).into_keys());
            }
        }
        for (k, e) in pk {
            if k.is_empty() || e.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(idx) = k.rfind("node_modules/") else {
                continue; // a workspace folder, not an installed package
            };
            let path_name = &k[idx + "node_modules/".len()..];
            let name = e
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(path_name)
                .to_string();
            let version = registry_version(e.get("version").and_then(Value::as_str).unwrap_or(""));
            let top = k.starts_with("node_modules/") && k.matches("node_modules/").count() == 1;
            let d = root.map(|_| top && direct.contains(path_name));
            let dev = Some(e.get("dev").and_then(Value::as_bool) == Some(true));
            out.push(pkg(NPM, &name, version, d, dev));
        }
        return Ok(out);
    }
    // lockfile v1: nested `dependencies`.
    let pj = package_json(dir);
    fn walk(
        m: &serde_json::Map<String, Value>,
        top: bool,
        pj: &Option<PkgJson>,
        out: &mut Vec<Package>,
    ) {
        for (name, e) in m {
            let version = registry_version(e.get("version").and_then(Value::as_str).unwrap_or(""));
            let direct = pj
                .as_ref()
                .map(|p| top && (p.deps.contains_key(name) || p.dev.contains_key(name)));
            let dev = Some(e.get("dev").and_then(Value::as_bool) == Some(true));
            let real = e
                .get("version")
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("npm:"))
                .and_then(|s| s.rsplit_once('@'))
                .map(|(n, _)| n.to_string())
                .unwrap_or_else(|| name.clone());
            out.push(pkg(NPM, &real, version, direct, dev));
            if let Some(sub) = e.get("dependencies").and_then(Value::as_object) {
                walk(sub, false, pj, out);
            }
        }
    }
    if let Some(m) = v.get("dependencies").and_then(Value::as_object) {
        walk(m, true, &pj, &mut out);
    } else if v.get("lockfileVersion").is_none() {
        return Err("no `packages` or `dependencies`: not an npm lockfile".into());
    }
    Ok(out)
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches('"').trim_matches('\'')
}

/// `name@range` -> (`name`, `range`), the name may start with `@scope/`.
fn split_spec(spec: &str) -> Option<(&str, &str)> {
    let spec = unquote(spec);
    let at = spec[1.min(spec.len())..].find('@')? + 1;
    Some((&spec[..at], &spec[at + 1..]))
}

pub fn yarn_lock(text: &str, dir: &Path) -> Result<Vec<Package>, String> {
    let pj = package_json(dir);
    let berry = text.contains("__metadata:");
    let mut out = Vec::new();
    let mut specs: Vec<String> = Vec::new();
    let mut version = String::new();
    let mut skip = false;
    let mut have = false;
    let mut flush =
        |specs: &mut Vec<String>, version: &mut String, skip: &mut bool, have: &mut bool| {
            if *have && !*skip && !version.is_empty() {
                if let Some((name, _)) = specs.first().and_then(|s| split_spec(s)) {
                    let direct = pj.as_ref().map(|p| {
                        specs.iter().any(|s| {
                            split_spec(s).is_some_and(|(n, r)| {
                                let r = r.strip_prefix("npm:").unwrap_or(r);
                                p.deps.get(n).is_some_and(|x| x == r)
                                    || p.dev.get(n).is_some_and(|x| x == r)
                            })
                        })
                    });
                    let dev = match direct {
                        Some(true) => Some(pj.as_ref().is_some_and(|p| {
                            !p.deps.contains_key(name) && p.dev.contains_key(name)
                        })),
                        _ => None,
                    };
                    out.push(pkg(NPM, name, registry_version(version), direct, dev));
                }
            }
            specs.clear();
            version.clear();
            *skip = false;
            *have = false;
        };
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            flush(&mut specs, &mut version, &mut skip, &mut have);
            let head = line.trim_end().trim_end_matches(':');
            if head == "__metadata" {
                continue;
            }
            specs = head.split(',').map(|s| unquote(s).to_string()).collect();
            have = true;
            // Berry: non-registry protocols are not installable releases.
            if berry
                && specs.iter().all(|s| {
                    ["@workspace:", "@link:", "@portal:", "@file:", "@exec:"]
                        .iter()
                        .any(|p| s.contains(p))
                })
            {
                skip = true;
            }
            continue;
        }
        let t = line.trim();
        if let Some(v) = t.strip_prefix("version") {
            let v = v.trim_start_matches(':').trim();
            if version.is_empty() {
                version = unquote(v).to_string();
            }
        } else if berry && t.starts_with("resolution:") {
            let r = unquote(t.trim_start_matches("resolution:"));
            if [
                "@workspace:",
                "@link:",
                "@portal:",
                "@file:",
                "@exec:",
                "@git",
                "@github:",
                "@https:",
            ]
            .iter()
            .any(|p| r.contains(p))
            {
                skip = true;
            }
        } else if !berry && t.starts_with("resolved ") {
            // classic: a git or tarball URL still has a version; keep it.
        }
    }
    flush(&mut specs, &mut version, &mut skip, &mut have);
    if out.is_empty() && !text.contains("version") {
        return Err("no packages found".into());
    }
    Ok(out)
}

pub fn pnpm_lock(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let v: Value = serde_yaml_ng::from_str(text).map_err(|e| format!("not valid YAML: {}", e))?;
    // Direct dependencies: the root importer (v6+) or the top level (v5).
    let root = v.get("importers").and_then(|i| i.get(".")).unwrap_or(&v);
    let mut direct: BTreeMap<String, bool> = BTreeMap::new(); // name -> dev
    for (k, dev) in [
        ("dependencies", false),
        ("optionalDependencies", false),
        ("devDependencies", true),
    ] {
        if let Some(m) = root.get(k).and_then(Value::as_object) {
            for name in m.keys() {
                direct.insert(name.clone(), dev);
            }
        }
    }
    let have_direct = !direct.is_empty() || v.get("importers").is_some();
    let re_v5 = regex::Regex::new(r"^(.+?)/(\d[^/_]*)(_.*)?$").expect("static regex");
    let mut out = Vec::new();
    let Some(pk) = v.get("packages").and_then(Value::as_object) else {
        return Ok(out);
    };
    for (key, e) in pk {
        let mut k = key.trim_start_matches('/');
        if let Some(i) = k.find('(') {
            k = &k[..i];
        }
        let (name, version) = if let Some(c) = re_v5.captures(k) {
            (
                c.get(1).map_or("", |m| m.as_str()),
                c.get(2).map_or("", |m| m.as_str()),
            )
        } else if let Some(i) = k[1.min(k.len())..].find('@').map(|i| i + 1) {
            (&k[..i], &k[i + 1..])
        } else {
            continue;
        };
        let version = registry_version(version);
        if version.is_empty() {
            continue; // a tarball or git dependency
        }
        let (d, dev) = match direct.get(name) {
            Some(dev) => (Some(true), Some(*dev)),
            None => (
                have_direct.then_some(false),
                e.get("dev").and_then(Value::as_bool),
            ),
        };
        out.push(pkg(NPM, name, version, d, dev));
    }
    Ok(out)
}

// ---- Python -----------------------------------------------------------------------------------

/// One requirement line -> (name, pinned version or empty). `None` for options,
/// URLs and anything that is not a requirement.
pub fn requirement(line: &str) -> Option<(String, String)> {
    let mut l = line.trim();
    if l.is_empty() || l.starts_with('#') || l.starts_with('-') {
        return None;
    }
    if let Some(i) = l.find(" #") {
        l = l[..i].trim();
    }
    if let Some(i) = l.find(';') {
        l = l[..i].trim(); // environment marker
    }
    if l.contains("://") && !l.contains(" @ ") && !l.contains('@') {
        return None;
    }
    let re = regex::Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
        .expect("static regex");
    let c = re.captures(l)?;
    let name = c.get(1)?.as_str().to_string();
    let mut spec = c.get(3).map_or("", |m| m.as_str()).trim().to_string();
    // drop trailing options such as `--hash=sha256:...`
    if let Some(i) = spec.find(" --") {
        spec.truncate(i);
    }
    let spec = spec
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    let pinned = spec
        .strip_prefix("===")
        .or_else(|| spec.strip_prefix("=="))
        .map(str::trim)
        .filter(|v| {
            !v.is_empty()
                && !v.contains(',')
                && !v.contains('*')
                && !v.contains(' ')
                && !v.starts_with('=')
        });
    Some((name, pinned.unwrap_or("").to_string()))
}

pub fn requirements(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let mut out = Vec::new();
    let mut joined = String::new();
    let mut lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        if let Some(stripped) = raw.strip_suffix('\\') {
            joined.push_str(stripped);
            joined.push(' ');
        } else {
            joined.push_str(raw);
            lines.push(std::mem::take(&mut joined));
        }
    }
    if !joined.is_empty() {
        lines.push(joined);
    }
    for l in lines {
        if let Some((name, version)) = requirement(&l) {
            out.push(pkg(PYPI, &name, &version, None, None));
        }
    }
    Ok(out)
}

fn toml_doc(text: &str) -> Result<toml::Value, String> {
    toml::from_str(text).map_err(|e| format!("not valid TOML: {}", e))
}

fn pyproject_direct(dir: &Path) -> Option<BTreeSet<String>> {
    let t = std::fs::read_to_string(dir.join("pyproject.toml")).ok()?;
    let v: toml::Value = toml::from_str(&t).ok()?;
    let mut set = BTreeSet::new();
    let norm = |s: &str| s.to_ascii_lowercase().replace(['_', '.'], "-");
    if let Some(a) = v
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
    {
        for d in a.iter().filter_map(toml::Value::as_str) {
            if let Some((n, _)) = requirement(d) {
                set.insert(norm(&n));
            }
        }
    }
    if let Some(p) = v.get("tool").and_then(|t| t.get("poetry")) {
        let mut tables = vec![p.get("dependencies"), p.get("dev-dependencies")];
        if let Some(g) = p.get("group").and_then(toml::Value::as_table) {
            tables.extend(g.values().map(|x| x.get("dependencies")));
        }
        for t in tables
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_table)
        {
            set.extend(t.keys().filter(|k| *k != "python").map(|k| norm(k)));
        }
    }
    Some(set)
}

pub fn poetry_lock(text: &str, dir: &Path) -> Result<Vec<Package>, String> {
    let v = toml_doc(text)?;
    let direct = pyproject_direct(dir);
    let norm = |s: &str| s.to_ascii_lowercase().replace(['_', '.'], "-");
    let mut out = Vec::new();
    for p in v
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = p.get("name").and_then(toml::Value::as_str).unwrap_or("");
        let version = p.get("version").and_then(toml::Value::as_str).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let dev = if let Some(g) = p.get("groups").and_then(toml::Value::as_array) {
            Some(!g.iter().any(|x| x.as_str() == Some("main")))
        } else {
            p.get("category")
                .and_then(toml::Value::as_str)
                .map(|c| c == "dev")
        };
        let d = direct.as_ref().map(|s| s.contains(&norm(name)));
        out.push(pkg(PYPI, name, registry_version(version), d, dev));
    }
    Ok(out)
}

pub fn pipfile_lock(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let v = json(text)?;
    let mut out = Vec::new();
    for (sec, dev) in [("default", false), ("develop", true)] {
        for (name, e) in v.get(sec).and_then(Value::as_object).into_iter().flatten() {
            let ver = e
                .get("version")
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("=="))
                .unwrap_or("");
            out.push(pkg(PYPI, name, ver, None, Some(dev)));
        }
    }
    Ok(out)
}

pub fn uv_lock(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let v = toml_doc(text)?;
    let pkgs = v
        .get("package")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let is_local = |p: &toml::Value| {
        p.get("source")
            .and_then(toml::Value::as_table)
            .is_some_and(|s| {
                ["editable", "virtual", "directory", "path"]
                    .iter()
                    .any(|k| s.contains_key(*k))
            })
    };
    let dep_names = |p: &toml::Value, key: &str| -> Vec<String> {
        p.get(key)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|d| d.get("name").and_then(toml::Value::as_str))
            .map(str::to_string)
            .collect()
    };
    let mut direct: BTreeSet<String> = BTreeSet::new();
    let mut dev: BTreeSet<String> = BTreeSet::new();
    let mut have_root = false;
    for p in pkgs.iter().filter(|p| is_local(p)) {
        have_root = true;
        direct.extend(dep_names(p, "dependencies"));
        if let Some(t) = p.get("dev-dependencies").and_then(toml::Value::as_table) {
            for a in t.values().filter_map(toml::Value::as_array) {
                for d in a {
                    if let Some(n) = d.get("name").and_then(toml::Value::as_str) {
                        dev.insert(n.to_string());
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for p in pkgs.iter().filter(|p| !is_local(p)) {
        let name = p.get("name").and_then(toml::Value::as_str).unwrap_or("");
        let version = p.get("version").and_then(toml::Value::as_str).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let in_dev = dev.contains(name) && !direct.contains(name);
        let d = have_root.then(|| direct.contains(name) || dev.contains(name));
        let dv = have_root.then_some(in_dev).filter(|_| d == Some(true));
        out.push(pkg(PYPI, name, registry_version(version), d, dv));
    }
    Ok(out)
}

// ---- Go ---------------------------------------------------------------------------------------

/// `replace old [version] => (new version | local path)`: the target is `None` for a local path.
type Replace = (String, Option<String>, Option<(String, String)>);

pub fn go_mod(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let mut reqs: Vec<(String, String, bool)> = Vec::new();
    let mut replaces: Vec<Replace> = Vec::new();
    let mut block = "";
    for raw in text.lines() {
        let (code, comment) = match raw.split_once("//") {
            Some((a, b)) => (a.trim(), b),
            None => (raw.trim(), ""),
        };
        if code.is_empty() {
            continue;
        }
        if block.is_empty() {
            if let Some(b) = ["require", "replace"]
                .iter()
                .find(|b| code.strip_prefix(**b).is_some_and(|r| r.trim() == "("))
            {
                block = b;
                continue;
            }
        } else if code == ")" {
            block = "";
            continue;
        }
        let (kind, body) = if block.is_empty() {
            if let Some(r) = code.strip_prefix("require ") {
                ("require", r)
            } else if let Some(r) = code.strip_prefix("replace ") {
                ("replace", r)
            } else {
                continue;
            }
        } else {
            (block, code)
        };
        let toks: Vec<&str> = body.split_whitespace().collect();
        if kind == "require" && toks.len() >= 2 {
            reqs.push((
                toks[0].to_string(),
                toks[1].to_string(),
                !comment.trim().starts_with("indirect"),
            ));
        } else if kind == "replace" {
            if let Some(p) = toks.iter().position(|t| *t == "=>") {
                let old = toks[0].to_string();
                let old_v = (p >= 2).then(|| toks[1].to_string());
                let new = toks.get(p + 1).copied().unwrap_or("");
                let new_v = toks.get(p + 2).copied();
                let target = match new_v {
                    Some(v) if !new.starts_with('.') && !new.starts_with('/') => {
                        Some((new.to_string(), v.to_string()))
                    }
                    _ => None, // a local path: not a published release
                };
                replaces.push((old, old_v, target));
            }
        }
    }
    let mut out = Vec::new();
    for (name, version, direct) in reqs {
        let mut name = name;
        let mut version = version;
        let mut local = false;
        for (old, old_v, target) in &replaces {
            if *old == name && old_v.as_ref().is_none_or(|v| *v == version) {
                match target {
                    Some((n, v)) => {
                        name = n.clone();
                        version = v.clone();
                    }
                    None => local = true,
                }
            }
        }
        if local || !version.starts_with('v') {
            continue;
        }
        out.push(pkg(GO, &name, &version, Some(direct), None));
    }
    Ok(out)
}

/// A `go.sum` alone (no `go.mod` beside it): every module version it lists.
pub fn go_sum(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for l in text.lines() {
        let mut t = l.split_whitespace();
        let (Some(name), Some(ver)) = (t.next(), t.next()) else {
            continue;
        };
        let ver = ver.trim_end_matches("/go.mod");
        if ver.starts_with('v') && seen.insert((name.to_string(), ver.to_string())) {
            out.push(pkg(GO, name, ver, None, None));
        }
    }
    Ok(out)
}

// ---- Rust -------------------------------------------------------------------------------------

pub fn cargo_lock(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let v = toml_doc(text)?;
    let pkgs = v
        .get("package")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let source = |p: &toml::Value| {
        p.get("source")
            .and_then(toml::Value::as_str)
            .map(str::to_string)
    };
    let mut direct: BTreeSet<String> = BTreeSet::new();
    let mut have_root = false;
    for p in pkgs.iter().filter(|p| source(p).is_none()) {
        have_root = true;
        for d in p
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
        {
            if let Some(n) = d.split_whitespace().next() {
                direct.insert(n.to_string());
            }
        }
    }
    let mut out = Vec::new();
    for p in &pkgs {
        let Some(src) = source(p) else { continue };
        if !(src.starts_with("registry+") || src.starts_with("sparse+")) {
            continue; // git dependencies have no release version to look up
        }
        let name = p.get("name").and_then(toml::Value::as_str).unwrap_or("");
        let ver = p.get("version").and_then(toml::Value::as_str).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        out.push(pkg(
            CRATES,
            name,
            registry_version(ver),
            have_root.then(|| direct.contains(name)),
            None,
        ));
    }
    Ok(out)
}

// ---- Ruby -------------------------------------------------------------------------------------

pub fn gemfile_lock(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let spec = regex::Regex::new(r"^ {4}(\S+) \(([^)]+)\)\s*$").expect("static regex");
    let dep = regex::Regex::new(r"^ {2}(\S+?)!?(?: \(.*\))?\s*$").expect("static regex");
    let mut section = "";
    let mut direct: BTreeSet<String> = BTreeSet::new();
    let mut have_deps = false;
    let mut gems: Vec<(String, String)> = Vec::new();
    for l in text.lines() {
        if !l.starts_with(' ') && !l.trim().is_empty() {
            section = l.trim();
            if section == "DEPENDENCIES" {
                have_deps = true;
            }
            continue;
        }
        match section {
            "GEM" => {
                if let Some(c) = spec.captures(l) {
                    let ver = c[2].split('-').next().unwrap_or("").to_string();
                    gems.push((c[1].to_string(), ver));
                }
            }
            "DEPENDENCIES" => {
                if let Some(c) = dep.captures(l) {
                    direct.insert(c[1].to_string());
                }
            }
            _ => {}
        }
    }
    Ok(gems
        .into_iter()
        .map(|(n, v)| {
            let d = have_deps.then(|| direct.contains(&n));
            pkg(RUBYGEMS, &n, registry_version(&v), d, None)
        })
        .collect())
}

// ---- PHP --------------------------------------------------------------------------------------

pub fn composer_lock(text: &str, dir: &Path) -> Result<Vec<Package>, String> {
    let v = json(text)?;
    let cj = sibling_json(dir, "composer.json");
    let mut direct: BTreeSet<String> = BTreeSet::new();
    if let Some(c) = &cj {
        for k in ["require", "require-dev"] {
            direct.extend(obj_map(c, k).into_keys().map(|n| n.to_lowercase()));
        }
    }
    let mut out = Vec::new();
    for (sec, dev) in [("packages", false), ("packages-dev", true)] {
        for p in v.get(sec).and_then(Value::as_array).into_iter().flatten() {
            let name = p.get("name").and_then(Value::as_str).unwrap_or("");
            let ver = p.get("version").and_then(Value::as_str).unwrap_or("");
            let ver = ver.strip_prefix('v').unwrap_or(ver);
            if name.is_empty() {
                continue;
            }
            let d = cj.as_ref().map(|_| direct.contains(&name.to_lowercase()));
            out.push(pkg(
                PACKAGIST,
                &name.to_lowercase(),
                registry_version(ver),
                d,
                Some(dev),
            ));
        }
    }
    Ok(out)
}

// ---- Java -------------------------------------------------------------------------------------

pub fn pom_xml(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let mut t = regex::Regex::new(r"(?s)<!--.*?-->")
        .expect("static regex")
        .replace_all(text, "")
        .into_owned();
    for tag in ["dependencyManagement", "pluginManagement", "plugin"] {
        t = regex::Regex::new(&format!(r"(?s)<{0}[\s>].*?</{0}>", tag))
            .expect("static regex")
            .replace_all(&t, "")
            .into_owned();
    }
    let block = regex::Regex::new(r"(?s)<dependency>(.*?)</dependency>").expect("static regex");
    let excl = regex::Regex::new(r"(?s)<exclusions>.*?</exclusions>").expect("static regex");
    let tag = |body: &str, name: &str| -> String {
        regex::Regex::new(&format!(r"(?s)<{0}>\s*([^<]*?)\s*</{0}>", name))
            .expect("static regex")
            .captures(body)
            .map(|c| c[1].to_string())
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for c in block.captures_iter(&t) {
        let body = excl.replace_all(&c[1], "").into_owned();
        let (g, a) = (tag(&body, "groupId"), tag(&body, "artifactId"));
        if g.is_empty() || a.is_empty() || g.contains("${") || a.contains("${") {
            continue;
        }
        let mut v = tag(&body, "version");
        if let Some(inner) = v.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            v = inner.to_string(); // a hard requirement, `[1.2.3]`
        }
        let version =
            if v.is_empty() || v.contains("${") || v.contains(',') || v.starts_with(['[', '(']) {
                ""
            } else {
                v.as_str()
            };
        let scope = tag(&body, "scope");
        out.push(pkg(
            MAVEN,
            &format!("{}:{}", g, a),
            version,
            Some(true),
            Some(scope == "test"),
        ));
    }
    Ok(out)
}

pub fn gradle_lockfile(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let re = regex::Regex::new(r"^([^:#\s]+):([^:\s]+):([^=\s]+)=(.*)$").expect("static regex");
    let mut out = Vec::new();
    for l in text.lines() {
        let Some(c) = re.captures(l.trim()) else {
            continue;
        };
        let confs: Vec<&str> = c[4]
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let dev = !confs.is_empty() && confs.iter().all(|x| x.to_lowercase().starts_with("test"));
        out.push(pkg(
            MAVEN,
            &format!("{}:{}", &c[1], &c[2]),
            &c[3],
            None,
            Some(dev),
        ));
    }
    Ok(out)
}

// ---- .NET -------------------------------------------------------------------------------------

pub fn packages_lock_json(text: &str, _dir: &Path) -> Result<Vec<Package>, String> {
    let v = json(text)?;
    let mut seen: BTreeMap<(String, String), bool> = BTreeMap::new();
    for fw in v
        .get("dependencies")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
    {
        for (name, e) in fw.as_object().into_iter().flatten() {
            let ty = e.get("type").and_then(Value::as_str).unwrap_or("");
            if ty == "Project" {
                continue;
            }
            let ver = e.get("resolved").and_then(Value::as_str).unwrap_or("");
            let d = seen.entry((name.clone(), ver.to_string())).or_insert(false);
            *d |= ty == "Direct";
        }
    }
    Ok(seen
        .into_iter()
        .map(|((n, v), d)| pkg(NUGET, &n, registry_version(&v), Some(d), None))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn here() -> &'static Path {
        Path::new("/nonexistent-indra-test-dir")
    }

    fn find<'a>(v: &'a [Package], name: &str) -> &'a Package {
        v.iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("{} not found in {:?}", name, v))
    }

    #[test]
    fn package_lock_v3_marks_direct_and_dev() {
        let t = r#"{"lockfileVersion":3,"packages":{
          "":{"name":"app","dependencies":{"lodash":"^4.17.4"},"devDependencies":{"jest":"^29"}},
          "node_modules/lodash":{"version":"4.17.4"},
          "node_modules/minimist":{"version":"0.0.8"},
          "node_modules/jest":{"version":"29.0.0","dev":true},
          "node_modules/jest/node_modules/chalk":{"version":"4.1.2","dev":true},
          "packages/web":{"version":"1.0.0"},
          "node_modules/web":{"resolved":"packages/web","link":true}}}"#;
        let v = package_lock(t, here()).unwrap();
        assert_eq!(v.len(), 4);
        let l = find(&v, "lodash");
        assert_eq!(
            (l.version.as_str(), l.direct, l.dev),
            ("4.17.4", Some(true), Some(false))
        );
        assert_eq!(find(&v, "minimist").direct, Some(false));
        assert_eq!(find(&v, "jest").dev, Some(true));
        assert_eq!(find(&v, "chalk").direct, Some(false));
    }

    #[test]
    fn package_lock_v1_nests() {
        let t = r#"{"lockfileVersion":1,"dependencies":{
          "a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0","dev":true}}},
          "g":{"version":"github:x/y#abc"}}}"#;
        let v = package_lock(t, here()).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(find(&v, "b").version, "2.0.0");
        assert_eq!(find(&v, "b").dev, Some(true));
        assert_eq!(find(&v, "g").version, "");
        assert_eq!(find(&v, "a").direct, None);
    }

    #[test]
    fn yarn_classic_and_berry() {
        let classic = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.2.0\"\n  resolved \"https://x\"\n\nlodash@^4.17.4:\n  version \"4.17.4\"\n";
        let v = yarn_lock(classic, here()).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(find(&v, "@babel/core").version, "7.2.0");
        assert_eq!(find(&v, "lodash").version, "4.17.4");
        let berry = "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.4\":\n  version: 4.17.4\n  resolution: \"lodash@npm:4.17.4\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n";
        let v = yarn_lock(berry, here()).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "lodash");
        assert_eq!(v[0].version, "4.17.4");
    }

    #[test]
    fn pnpm_v5_v6_and_v9_keys() {
        let v5 = "lockfileVersion: 5.4\ndependencies:\n  lodash: 4.17.4\npackages:\n  /lodash/4.17.4:\n    dev: false\n  /@scope/pkg/1.0.0_react@18.0.0:\n    dev: true\n";
        let v = pnpm_lock(v5, here()).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(find(&v, "lodash").direct, Some(true));
        assert_eq!(find(&v, "@scope/pkg").version, "1.0.0");
        assert_eq!(find(&v, "@scope/pkg").dev, Some(true));
        let v9 = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4\n        version: 4.17.4\n    devDependencies:\n      jest:\n        specifier: ^29\n        version: 29.0.0(@types/node@18)\npackages:\n  lodash@4.17.4:\n    resolution: {integrity: x}\n  jest@29.0.0:\n    resolution: {integrity: y}\n  '@scope/pkg@1.0.0':\n    resolution: {integrity: z}\n";
        let v = pnpm_lock(v9, here()).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(find(&v, "jest").dev, Some(true));
        assert_eq!(find(&v, "@scope/pkg").direct, Some(false));
        assert_eq!(find(&v, "@scope/pkg").version, "1.0.0");
    }

    #[test]
    fn requirements_only_exact_pins_have_versions() {
        let t = "# c\njinja2==2.4.1\nRequests[security] == 2.19.0 ; python_version > '3'\nflask>=1.0\nnumpy==1.*\n-r other.txt\n-e .\ngit+https://x/y.git\ndjango==3.0 --hash=sha256:abc\nsix  # inline\nfoo==1.0 \\\n    --hash=sha256:aa\n";
        let v = requirements(t, here()).unwrap();
        let get = |n: &str| find(&v, n).version.clone();
        assert_eq!(get("jinja2"), "2.4.1");
        assert_eq!(get("Requests"), "2.19.0");
        assert_eq!(get("flask"), "");
        assert_eq!(get("numpy"), "");
        assert_eq!(get("django"), "3.0");
        assert_eq!(get("six"), "");
        assert_eq!(get("foo"), "1.0");
        assert_eq!(v.len(), 7);
    }

    #[test]
    fn poetry_pipfile_and_uv() {
        let p = "[[package]]\nname = \"jinja2\"\nversion = \"2.4.1\"\ncategory = \"dev\"\n\n[[package]]\nname = \"requests\"\nversion = \"2.19.0\"\ngroups = [\"main\"]\n";
        let v = poetry_lock(p, here()).unwrap();
        assert_eq!(find(&v, "jinja2").dev, Some(true));
        assert_eq!(find(&v, "requests").dev, Some(false));
        let pf = r#"{"default":{"jinja2":{"version":"==2.4.1"}},"develop":{"pytest":{"version":"==7.0.0"},"loc":{"path":"."}}}"#;
        let v = pipfile_lock(pf, here()).unwrap();
        assert_eq!(find(&v, "jinja2").version, "2.4.1");
        assert_eq!(find(&v, "pytest").dev, Some(true));
        assert_eq!(find(&v, "loc").version, "");
        let uv = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"jinja2\" }]\n\n[[package]]\nname = \"jinja2\"\nversion = \"2.4.1\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = [{ name = \"markupsafe\" }]\n\n[[package]]\nname = \"markupsafe\"\nversion = \"2.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        let v = uv_lock(uv, here()).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(find(&v, "jinja2").direct, Some(true));
        assert_eq!(find(&v, "markupsafe").direct, Some(false));
    }

    #[test]
    fn go_mod_requires_indirect_and_replace() {
        let t = "module x\n\ngo 1.21\n\nrequire golang.org/x/net v0.0.1\n\nrequire (\n\tgithub.com/a/b v1.2.3 // indirect\n\tgithub.com/c/d v1.0.0\n\tgithub.com/e/f v1.0.0\n\tgithub.com/g/h v1.0.0\n)\n\nreplace github.com/e/f => ../f\nreplace github.com/g/h v1.0.0 => github.com/g/h v1.0.1\n";
        let v = go_mod(t, here()).unwrap();
        assert_eq!(v.len(), 4);
        assert_eq!(find(&v, "github.com/a/b").direct, Some(false));
        assert_eq!(find(&v, "golang.org/x/net").direct, Some(true));
        assert_eq!(find(&v, "github.com/g/h").version, "v1.0.1");
        assert!(v.iter().all(|p| p.name != "github.com/e/f"));
        let s = go_sum("a.b/c v1.0.0 h1:x=\na.b/c v1.0.0/go.mod h1:y=\n", here()).unwrap();
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn cargo_lock_skips_local_and_git() {
        let t = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"serde\", \"time 0.1.0\"]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"time\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\"libc\"]\n\n[[package]]\nname = \"libc\"\nversion = \"0.2.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"g\"\nversion = \"1.0.0\"\nsource = \"git+https://x/g\"\n";
        let v = cargo_lock(t, here()).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(find(&v, "serde").direct, Some(true));
        assert_eq!(find(&v, "libc").direct, Some(false));
    }

    #[test]
    fn gemfile_lock_specs_and_platforms() {
        let t = "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.10.0-x86_64-linux)\n      mini_portile2 (~> 2.4)\n    mini_portile2 (2.4.0)\n    rails (5.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (= 5.0.0)\n  nokogiri!\n";
        let v = gemfile_lock(t, here()).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(find(&v, "nokogiri").version, "1.10.0");
        assert_eq!(find(&v, "nokogiri").direct, Some(true));
        assert_eq!(find(&v, "mini_portile2").direct, Some(false));
    }

    #[test]
    fn composer_lock_dev_split() {
        let t = r#"{"packages":[{"name":"Monolog/Monolog","version":"v1.0.0"},{"name":"x/y","version":"dev-master"}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.0.0"}]}"#;
        let v = composer_lock(t, here()).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(find(&v, "monolog/monolog").version, "1.0.0");
        assert_eq!(find(&v, "x/y").version, "");
        assert_eq!(find(&v, "phpunit/phpunit").dev, Some(true));
    }

    #[test]
    fn pom_literal_versions_only() {
        let t = "<project><dependencyManagement><dependencies><dependency><groupId>m</groupId><artifactId>managed</artifactId><version>9</version></dependency></dependencies></dependencyManagement>\n<dependencies>\n<!-- <dependency><groupId>c</groupId><artifactId>commented</artifactId><version>1</version></dependency> -->\n<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>\n<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency>\n<dependency><groupId>a</groupId><artifactId>prop</artifactId><version>${a.version}</version><exclusions><exclusion><groupId>e</groupId><artifactId>e</artifactId></exclusion></exclusions></dependency>\n<dependency><groupId>a</groupId><artifactId>nover</artifactId></dependency>\n</dependencies><build><plugins><plugin><dependencies><dependency><groupId>p</groupId><artifactId>p</artifactId><version>1</version></dependency></dependencies></plugin></plugins></build></project>";
        let v = pom_xml(t, here()).unwrap();
        assert_eq!(v.len(), 4);
        assert_eq!(
            find(&v, "org.apache.logging.log4j:log4j-core").version,
            "2.14.1"
        );
        assert_eq!(find(&v, "junit:junit").dev, Some(true));
        assert_eq!(find(&v, "a:prop").version, "");
        assert_eq!(find(&v, "a:nover").version, "");
    }

    #[test]
    fn gradle_lockfile_and_nuget() {
        let t = "# comment\ncom.google.guava:guava:30.0-jre=compileClasspath,runtimeClasspath\njunit:junit:4.12=testCompileClasspath\nempty=annotationProcessor\n";
        let v = gradle_lockfile(t, here()).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(find(&v, "junit:junit").dev, Some(true));
        assert_eq!(find(&v, "com.google.guava:guava").dev, Some(false));
        let n = r#"{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"},"Other":{"type":"Transitive","resolved":"1.0.0"},"Self":{"type":"Project"}},"net7.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}}}}"#;
        let v = packages_lock_json(n, here()).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(find(&v, "Newtonsoft.Json").direct, Some(true));
        assert_eq!(find(&v, "Other").direct, Some(false));
    }

    #[test]
    fn malformed_input_is_an_error_or_empty_never_a_panic() {
        assert!(package_lock("{", here()).is_err());
        assert!(cargo_lock("not toml [[", here()).is_err());
        assert!(composer_lock("[1,2", here()).is_err());
        assert!(requirements("\u{0}\u{1}\n==\n[x]", here()).is_ok());
        assert!(go_mod("require (\n", here()).is_ok());
        assert!(pom_xml("<dependency><groupId>", here()).is_ok());
    }
}
