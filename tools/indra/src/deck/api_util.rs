//! Shared helpers for the console's page APIs (`src/deck/api_*.rs`).
//!
//! Every page module builds on these instead of rolling its own:
//!
//! - [`TargetQ`], [`targets`] and [`target_dir`]: a harness target by index,
//!   as a folder on this machine (the same list and order the launch form and
//!   `POST /api/procs` use, so an index means the same folder everywhere);
//! - [`confined`], [`confined_file`] and [`confined_new`]: a path the browser
//!   sent, resolved inside a target and inside one of the allowed top
//!   folders, or refused (`..`, absolute paths, drive letters, `:` and
//!   symlinks that leave either are all refused);
//! - [`read_text`], [`read_head`] and [`walk`]: reading with size caps, and
//!   listing a folder without following symlinks;
//! - [`blocking`]: file and CPU work off the async runtime;
//! - [`writable`]: refuse changes when the console is read-only;
//! - the error helpers (`bad`, `not_found`, `forbidden`, `too_large`, ...)
//!   that answer `{ "error": "..." }` with the right status.
//!
//! It also serves `GET /api/targets` (the target picker on every page) and
//! [`ping`], the answer of each page module's `GET /api/<name>/ping`.

// The page modules use these as their pages grow; until then some go unused.
#![allow(dead_code, unused_imports)]

use crate::deck::config::Harness;
pub(crate) use crate::deck::web::{
    bad, conflict, forbidden, internal, not_found, ApiError, ApiResult, App,
};
use axum::extract::{Query, Request, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The most a page reads of one file by default (4 MB).
pub const READ_CAP: u64 = 4 << 20;
/// The most entries [`walk`] lists by default.
pub const WALK_CAP: usize = 5000;
/// How deep [`walk`] goes below its folder.
const WALK_DEPTH: usize = 12;

/// 413: what was asked for is larger than the cap.
pub(crate) fn too_large(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::PAYLOAD_TOO_LARGE, msg.into())
}

/// Refuse a change when the console runs read-only. Role checks happen in
/// the guard (`users::needed`); this is the `--read-only` switch.
pub(crate) fn writable(app: &App) -> ApiResult<()> {
    if app.settings().read_only {
        return Err(forbidden("indra is running read-only"));
    }
    Ok(())
}

/// Run file or CPU work on the blocking pool and pass its result on.
pub(crate) async fn blocking<T, F>(f: F) -> ApiResult<T>
where
    F: FnOnce() -> ApiResult<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| internal(format!("the task failed: {}", e)))?
}

// ---- targets -------------------------------------------------------------------

/// `?h=<harness>&target=<index>`: which harness, and which of its targets on
/// this machine (default the first).
#[derive(Debug, Default, Deserialize)]
pub struct TargetQ {
    pub h: Option<String>,
    #[serde(default)]
    pub target: usize,
}

/// The harness's targets on this machine, in the order the launch form and
/// `POST /api/procs` use (folders set in Machines replace the harness's).
pub(crate) fn targets(app: &App, h: Option<&str>) -> ApiResult<(Harness, Vec<PathBuf>)> {
    let harness = app.harness(h)?;
    let list = crate::deck::web::node_targets(app, &harness, crate::deck::nodes::LOCAL)?;
    Ok((harness, list.into_iter().map(PathBuf::from).collect()))
}

/// Target number `index` as a canonical folder on this machine.
pub(crate) fn target_dir(app: &App, h: Option<&str>, index: usize) -> ApiResult<PathBuf> {
    let (_, list) = targets(app, h)?;
    let t = list
        .get(index)
        .ok_or_else(|| bad(format!("no target number {} in this harness", index)))?;
    let c = std::fs::canonicalize(t)
        .map_err(|_| not_found(format!("the target folder {} does not exist", t.display())))?;
    if !c.is_dir() {
        return Err(bad(format!("the target {} is not a folder", t.display())));
    }
    Ok(c)
}

/// `GET /api/targets?h=`: the targets for the page's target picker.
async fn targets_list(
    State(app): State<Arc<App>>,
    Query(q): Query<TargetQ>,
) -> ApiResult<Json<Value>> {
    let (_, list) = targets(&app, q.h.as_deref())?;
    Ok(Json(json!(list
        .iter()
        .enumerate()
        .map(|(i, p)| json!({
            "index": i,
            "path": p.display().to_string(),
            "name": p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string()),
            "exists": p.is_dir(),
        }))
        .collect::<Vec<_>>())))
}

/// The answer of each page module's `GET /api/<name>/ping`: the module is
/// wired, behind the guard, and who asked.
pub(crate) fn ping(page: &str, req: &Request) -> Json<Value> {
    let w = crate::deck::web::who(req.extensions());
    Json(json!({
        "ok": true, "page": page, "version": env!("CARGO_PKG_VERSION"),
        "user": w.user, "role": w.role.as_str(),
    }))
}

/// Routes every page shares.
pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/api/targets", get(targets_list))
}

// ---- confinement ------------------------------------------------------------------

/// The parts of a relative path the browser sent, or a refusal. Both `/` and
/// `\` separate; empty and `.` parts are dropped.
fn parts(rel: &str) -> ApiResult<Vec<String>> {
    let r = rel.replace('\\', "/");
    if r.starts_with('/') || r.contains(':') || r.contains('\0') {
        return Err(forbidden("only a path relative to the target is allowed"));
    }
    let mut out = Vec::new();
    for p in r.split('/') {
        match p {
            "" | "." => {}
            ".." => return Err(forbidden("'..' is not allowed in a path")),
            _ => out.push(p.to_string()),
        }
    }
    Ok(out)
}

/// The top folders, canonical (those that exist).
fn tops(base: &Path, allowed: &[&str]) -> Vec<PathBuf> {
    allowed
        .iter()
        .filter_map(|a| std::fs::canonicalize(base.join(a)).ok())
        .collect()
}

fn inside(base: &Path, tops: &[PathBuf], allowed: &[&str], p: &Path) -> ApiResult<()> {
    if !p.starts_with(base) {
        return Err(forbidden("that path leaves the target"));
    }
    if !allowed.is_empty() && !tops.iter().any(|t| p.starts_with(t)) {
        return Err(forbidden(format!(
            "only these folders of the target are allowed here: {}",
            allowed.join(", ")
        )));
    }
    Ok(())
}

fn first_allowed(parts: &[String], allowed: &[&str]) -> ApiResult<()> {
    if allowed.is_empty() {
        return Ok(());
    }
    match parts.first() {
        Some(p) if allowed.contains(&p.as_str()) => Ok(()),
        _ => Err(forbidden(format!(
            "only these folders of the target are allowed here: {}",
            allowed.join(", ")
        ))),
    }
}

/// `rel` resolved inside `target`, as an existing canonical path (file or
/// folder). With `allowed` top folders (e.g. `&["detections", "triage"]`),
/// the path must lie under one of them, after symlinks are resolved too. An
/// empty `allowed` allows the whole target (and an empty `rel` is the target).
pub(crate) fn confined(target: &Path, rel: &str, allowed: &[&str]) -> ApiResult<PathBuf> {
    let ps = parts(rel)?;
    first_allowed(&ps, allowed)?;
    let base =
        std::fs::canonicalize(target).map_err(|_| not_found("the target folder does not exist"))?;
    let mut p = base.clone();
    for x in &ps {
        p.push(x);
    }
    let p = std::fs::canonicalize(&p).map_err(|_| not_found(format!("no such path: {}", rel)))?;
    inside(&base, &tops(&base, allowed), allowed, &p)?;
    Ok(p)
}

/// [`confined`], and it must be a file.
pub(crate) fn confined_file(target: &Path, rel: &str, allowed: &[&str]) -> ApiResult<PathBuf> {
    let p = confined(target, rel, allowed)?;
    if !p.is_file() {
        return Err(bad(format!("{} is not a file", rel)));
    }
    Ok(p)
}

/// Where to write `rel` inside `target` (the file may not exist yet). Missing
/// folders on the way are created inside the target; an existing symlink at
/// the end is refused, so a write never follows one out.
pub(crate) fn confined_new(target: &Path, rel: &str, allowed: &[&str]) -> ApiResult<PathBuf> {
    let ps = parts(rel)?;
    first_allowed(&ps, allowed)?;
    let (name, dirs) = ps
        .split_last()
        .ok_or_else(|| bad("a file name is required"))?;
    if !allowed.is_empty() && dirs.is_empty() {
        return Err(forbidden(format!(
            "files go inside one of these folders: {}",
            allowed.join(", ")
        )));
    }
    let base =
        std::fs::canonicalize(target).map_err(|_| not_found("the target folder does not exist"))?;
    // The deepest folder that exists, then the rest created below it.
    let mut have = base.clone();
    let mut i = 0;
    while i < dirs.len() {
        let next = have.join(&dirs[i]);
        if std::fs::symlink_metadata(&next).is_err() {
            break;
        }
        have = std::fs::canonicalize(&next).map_err(|e| internal(e.to_string()))?;
        if !have.is_dir() {
            return Err(bad(format!("{} is not a folder", dirs[i])));
        }
        i += 1;
    }
    let pre = tops(&base, allowed);
    // The existing part must already be inside; then nothing created below
    // it can leave (the new parts are plain names).
    if i > 0 || allowed.is_empty() {
        inside(&base, &pre, allowed, &have)?;
    }
    if i < dirs.len() {
        let mut d = have.clone();
        for x in &dirs[i..] {
            d.push(x);
        }
        std::fs::create_dir_all(&d).map_err(|e| internal(e.to_string()))?;
        have = std::fs::canonicalize(&d).map_err(|e| internal(e.to_string()))?;
        inside(&base, &tops(&base, allowed), allowed, &have)?;
    }
    let out = have.join(name);
    if let Ok(m) = std::fs::symlink_metadata(&out) {
        if m.file_type().is_symlink() {
            return Err(forbidden("refusing to write through a symlink"));
        }
        if m.is_dir() {
            return Err(bad(format!("{} is a folder", rel)));
        }
    }
    Ok(out)
}

/// `p` relative to `base`, with `/` separators (for answers and links).
pub(crate) fn rel_path(base: &Path, p: &Path) -> String {
    p.strip_prefix(base)
        .unwrap_or(p)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

// ---- reading ---------------------------------------------------------------------

/// A whole text file, refused (413) when larger than `cap`. Invalid UTF-8 is
/// replaced, never an error.
pub(crate) fn read_text(p: &Path, cap: u64) -> ApiResult<String> {
    let len = std::fs::metadata(p)
        .map_err(|_| not_found("no such file"))?
        .len();
    if len > cap {
        return Err(too_large(format!(
            "the file is {} bytes; the most read here is {}",
            len, cap
        )));
    }
    let b = std::fs::read(p).map_err(|e| not_found(e.to_string()))?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

/// The first `cap` bytes of a file, and whether it was cut.
pub(crate) fn read_head(p: &Path, cap: u64) -> ApiResult<(String, bool)> {
    use std::io::Read;
    let f = std::fs::File::open(p).map_err(|_| not_found("no such file"))?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut buf = Vec::new();
    f.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| internal(e.to_string()))?;
    Ok((String::from_utf8_lossy(&buf).into_owned(), len > cap))
}

/// One file [`walk`] found.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Entry {
    /// Relative to the target, `/` separated.
    pub rel: String,
    pub size: u64,
    /// Unix seconds.
    pub modified: u64,
}

/// The files under `target/<top>` (`""`: the whole target) that `keep`
/// accepts (given the path relative to the target), newest first, at most
/// `max`; the flag says the list was cut. Symlinks are never followed;
/// `.git`, `node_modules` and `target` folders are skipped. A missing folder
/// is an empty list.
pub(crate) fn walk(
    target: &Path,
    top: &str,
    keep: impl Fn(&str) -> bool,
    max: usize,
) -> ApiResult<(Vec<Entry>, bool)> {
    let base =
        std::fs::canonicalize(target).map_err(|_| not_found("the target folder does not exist"))?;
    let start = match confined(&base, top, &[]) {
        Ok(p) if p.is_dir() => p,
        Ok(_) => return Err(bad(format!("{} is not a folder", top))),
        Err(e) if e.0 == StatusCode::NOT_FOUND => return Ok((vec![], false)),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    let mut cut = false;
    let mut stack = vec![(start, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                let n = e.file_name();
                let n = n.to_string_lossy();
                if depth < WALK_DEPTH && !matches!(n.as_ref(), ".git" | "node_modules" | "target") {
                    stack.push((p, depth + 1));
                }
                continue;
            }
            let rel = rel_path(&base, &p);
            if !keep(&rel) {
                continue;
            }
            if out.len() >= max {
                cut = true;
                continue;
            }
            let m = e.metadata().ok();
            out.push(Entry {
                rel,
                size: m.as_ref().map(|m| m.len()).unwrap_or(0),
                modified: crate::deck::discover::mtime(&p),
            });
        }
    }
    out.sort_by(|a, b| b.modified.cmp(&a.modified).then(a.rel.cmp(&b.rel)));
    Ok((out, cut))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("indra-apiutil-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn w(p: &Path, s: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    fn status<T: std::fmt::Debug>(r: ApiResult<T>) -> StatusCode {
        match r {
            Ok(v) => panic!("expected a refusal, got {:?}", v),
            Err(e) => e.0,
        }
    }

    #[test]
    fn confined_traversal_and_absolute_paths() {
        let d = tmp("trav");
        let t = d.join("target");
        w(&t.join("detections/rules/a.yml"), "title: a\n");
        w(&t.join("triage/x.md"), "x");
        w(&d.join("outside.txt"), "secret");
        let base = std::fs::canonicalize(&t).unwrap();
        let ok = confined(&t, "detections/rules/a.yml", &["detections"]).unwrap();
        assert_eq!(ok, base.join("detections").join("rules").join("a.yml"));
        assert_eq!(rel_path(&base, &ok), "detections/rules/a.yml");
        // A folder is fine for confined, not for confined_file.
        assert!(confined(&t, "detections", &["detections"])
            .unwrap()
            .is_dir());
        assert_eq!(
            status(confined_file(&t, "detections", &["detections"])),
            StatusCode::BAD_REQUEST
        );
        // Leaving the target, by '..' or by an absolute path.
        for bad_rel in [
            "../outside.txt",
            "detections/../../outside.txt",
            "detections/rules/../../triage/x.md",
            "/etc/passwd",
            "C:/Windows/win.ini",
            "c:outside.txt",
            "detections/a.yml:stream",
        ] {
            assert_eq!(
                status(confined(&t, bad_rel, &["detections"])),
                StatusCode::FORBIDDEN,
                "{}",
                bad_rel
            );
        }
        // Outside the allowed top folders, though inside the target.
        assert_eq!(
            status(confined(&t, "triage/x.md", &["detections"])),
            StatusCode::FORBIDDEN
        );
        assert!(confined(&t, "triage/x.md", &["detections", "triage"]).is_ok());
        assert!(confined(&t, "triage/x.md", &[]).is_ok());
        // The target itself only when every folder is allowed.
        assert_eq!(confined(&t, "", &[]).unwrap(), base);
        assert_eq!(
            status(confined(&t, "", &["detections"])),
            StatusCode::FORBIDDEN
        );
        // Missing is 404, not a refusal.
        assert_eq!(
            status(confined(&t, "detections/none.yml", &["detections"])),
            StatusCode::NOT_FOUND
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn confined_windows_separators() {
        let d = tmp("win");
        let t = d.join("target");
        w(&t.join("detections/rules/a.yml"), "a");
        w(&d.join("outside.txt"), "secret");
        let p = confined(&t, "detections\\rules\\a.yml", &["detections"]).unwrap();
        assert!(p.ends_with(Path::new("detections").join("rules").join("a.yml")));
        for bad_rel in [
            "detections\\..\\..\\outside.txt",
            "..\\outside.txt",
            "\\\\server\\share\\x",
            "\\outside.txt",
            "C:\\outside.txt",
        ] {
            assert_eq!(
                status(confined(&t, bad_rel, &["detections"])),
                StatusCode::FORBIDDEN,
                "{}",
                bad_rel
            );
        }
        assert_eq!(
            status(confined_new(
                &t,
                "detections\\..\\..\\x.yml",
                &["detections"]
            )),
            StatusCode::FORBIDDEN
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[cfg(unix)]
    #[test]
    fn confined_symlink_escape() {
        use std::os::unix::fs::symlink;
        let d = tmp("link");
        let t = d.join("target");
        w(&t.join("detections/a.yml"), "a");
        w(&t.join("triage/b.md"), "b");
        w(&d.join("outside/secret.txt"), "secret");
        // Out of the target.
        symlink(d.join("outside/secret.txt"), t.join("detections/leak.txt")).unwrap();
        symlink(d.join("outside"), t.join("detections/out")).unwrap();
        // Inside the target, but out of the allowed folder.
        symlink(t.join("triage/b.md"), t.join("detections/side.md")).unwrap();
        // The allowed top folder itself pointing out.
        symlink(d.join("outside"), t.join("hunts")).unwrap();
        for (rel, allowed) in [
            ("detections/leak.txt", vec!["detections"]),
            ("detections/out/secret.txt", vec!["detections"]),
            ("detections/side.md", vec!["detections"]),
            ("hunts/secret.txt", vec!["hunts"]),
        ] {
            assert_eq!(
                status(confined(&t, rel, &allowed)),
                StatusCode::FORBIDDEN,
                "{}",
                rel
            );
        }
        assert!(confined(&t, "detections/side.md", &["detections", "triage"]).is_ok());
        // Writing: never through a symlink, never into a linked folder.
        assert_eq!(
            status(confined_new(&t, "detections/leak.txt", &["detections"])),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(confined_new(&t, "detections/out/new.txt", &["detections"])),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(confined_new(&t, "hunts/new/x.md", &["hunts"])),
            StatusCode::FORBIDDEN
        );
        assert!(!d.join("outside/new").exists());
        // walk does not follow links.
        let (list, _) = walk(&t, "detections", |_| true, 100).unwrap();
        let rels: Vec<_> = list.iter().map(|e| e.rel.as_str()).collect();
        assert_eq!(rels, vec!["detections/a.yml"]);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn confined_new_creates_inside_only() {
        let d = tmp("new");
        let t = d.join("target");
        std::fs::create_dir_all(&t).unwrap();
        let p = confined_new(&t, "detections/new/rule.yml", &["detections"]).unwrap();
        assert!(p.parent().unwrap().is_dir());
        assert!(p.ends_with(Path::new("detections").join("new").join("rule.yml")));
        std::fs::write(&p, "x").unwrap();
        // Overwriting a file is the caller's choice; a folder is not a file.
        assert!(confined_new(&t, "detections/new/rule.yml", &["detections"]).is_ok());
        assert_eq!(
            status(confined_new(&t, "detections/new", &["detections"])),
            StatusCode::BAD_REQUEST
        );
        // A file straight in the target, or in another folder: refused.
        assert_eq!(
            status(confined_new(&t, "rule.yml", &["detections"])),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(confined_new(&t, "triage/x.md", &["detections"])),
            StatusCode::FORBIDDEN
        );
        assert!(!t.join("triage").exists());
        assert_eq!(status(confined_new(&t, "", &[])), StatusCode::BAD_REQUEST);
        assert!(confined_new(&t, "notes.md", &[]).is_ok());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn reading_with_caps_and_walking() {
        let d = tmp("read");
        let t = d.join("target");
        w(&t.join("reports/a.md"), "hello\n");
        w(&t.join("reports/big.txt"), &"x".repeat(5000));
        w(&t.join("reports/sub/b.md"), "b");
        w(&t.join("reports/.git/c.md"), "skipped");
        std::fs::write(t.join("reports/bad.bin"), [0x66, 0xff, 0x6f]).unwrap();
        assert_eq!(
            read_text(&t.join("reports/a.md"), READ_CAP).unwrap(),
            "hello\n"
        );
        assert_eq!(
            status(read_text(&t.join("reports/big.txt"), 1000)),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            status(read_text(&t.join("reports/none"), 1000)),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            read_text(&t.join("reports/bad.bin"), 100).unwrap(),
            "f\u{fffd}o"
        );
        let (head, cut) = read_head(&t.join("reports/big.txt"), 10).unwrap();
        assert_eq!((head.len(), cut), (10, true));
        let (head, cut) = read_head(&t.join("reports/a.md"), 10).unwrap();
        assert_eq!((head.as_str(), cut), ("hello\n", false));

        let (list, cut) = walk(&t, "reports", |r| r.ends_with(".md"), 100).unwrap();
        let mut rels: Vec<_> = list.iter().map(|e| e.rel.clone()).collect();
        rels.sort();
        assert_eq!(rels, vec!["reports/a.md", "reports/sub/b.md"]);
        assert!(!cut);
        let (list, cut) = walk(&t, "reports", |_| true, 2).unwrap();
        assert_eq!((list.len(), cut), (2, true));
        // A missing folder is empty; a path out of the target is refused.
        assert!(walk(&t, "hunts", |_| true, 10).unwrap().0.is_empty());
        assert_eq!(status(walk(&t, "../", |_| true, 10)), StatusCode::FORBIDDEN);
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test]
    async fn blocking_passes_results_and_errors() {
        assert_eq!(blocking(|| Ok(41 + 1)).await.unwrap(), 42);
        let e = blocking(|| -> ApiResult<()> { Err(bad("no")) })
            .await
            .unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::BAD_REQUEST, "no"));
    }
}
