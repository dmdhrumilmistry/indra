//! `indra.db`: the database of the console, in the data folder.
//!
//! One SQLite file, built into the program: nothing to install or start. Two
//! kinds of tables:
//!
//! - a **graph**: `node(id, kind, label, props)` and `edge(src, rel, dst,
//!   props)`, with what the reviews found (see `api_findings`);
//! - **rows**: `row(kind, id, pos, body)`, the console's own records as JSON:
//!   what people decided about a finding, boards, learnings, lessons,
//!   workflow runs, plans, sessions, and so on.
//!
//! Several programs may have it open at once (the console, `indra mcp`,
//! `indra run`): writes wait for each other, readers never wait.
//!
//! Not in here, on purpose: secrets (`secrets/vault.json`, encrypted), users
//! and node keys (so a copy of the database signs nobody in), the audit log
//! and the sessions' logs (append-only files), and the memory notes (Markdown,
//! so other programs can read them).
//!
//! An older indra kept JSON files. They are read once, when the database is
//! made, and left as they were.

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Weak};

pub const FILE: &str = "indra.db";

/// The schema's version. A new one gets a step in [`migrate`].
const VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE node (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, props TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX node_kind ON node (kind);
CREATE TABLE edge (
  src TEXT NOT NULL, rel TEXT NOT NULL, dst TEXT NOT NULL, props TEXT NOT NULL,
  PRIMARY KEY (src, rel, dst)
);
CREATE INDEX edge_back ON edge (dst, rel);
CREATE TABLE row (
  kind TEXT NOT NULL, id TEXT NOT NULL, pos INTEGER NOT NULL, body TEXT NOT NULL,
  PRIMARY KEY (kind, id)
);
CREATE TABLE counter (kind TEXT PRIMARY KEY, last INTEGER NOT NULL) WITHOUT ROWID;
";

/// The JSON files of an older indra: file, kind, and the list in it that
/// becomes one row per entry (none: the whole file is one row).
const OLD_FILES: [(&str, &str, &str); 7] = [
    ("board.json", "board", "items"),
    ("learnings.json", "learnings", "items"),
    ("lessons/lessons.json", "lessons", "lessons"),
    ("triggers/state.json", "triggers", ""),
    ("accounts.json", "accounts", ""),
    ("installed.json", "installed", ""),
    ("marketplaces/state.json", "marketplaces", ""),
];

pub struct Db {
    path: PathBuf,
    conn: Mutex<Connection>,
}

/// An error as the rest of the console has them.
pub fn er(e: impl std::fmt::Display) -> String {
    format!("the database: {}", e)
}

/// One connection per data folder in this program.
static OPEN: LazyLock<Mutex<HashMap<PathBuf, Weak<Db>>>> = LazyLock::new(Default::default);

impl Db {
    /// The database of a data folder, made (and filled from an older indra's
    /// files) when it is not there yet.
    pub fn open(data_dir: &Path) -> Result<Arc<Db>, String> {
        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("cannot create {}: {}", data_dir.display(), e))?;
        let dir = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        let (key, path) = (dir.join(FILE), data_dir.join(FILE));
        let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(db) = open.get(&key).and_then(Weak::upgrade) {
            // Somebody deleted the folder under it (a test, a reset): start again.
            if path.exists() {
                return Ok(db);
            }
        }
        open.retain(|_, w| w.strong_count() > 0);
        let say = |e: String| format!("cannot open {}: {}", path.display(), e);
        owner_only(&path).map_err(|e| say(e.to_string()))?;
        let conn = Connection::open(&path).map_err(|e| say(e.to_string()))?;
        let db = Arc::new(Db::set_up(conn, data_dir, path.clone()).map_err(say)?);
        open.insert(key, Arc::downgrade(&db));
        Ok(db)
    }

    /// Like [`Db::open`], for commands that can do their work without it: when
    /// it cannot be opened it says so, and nothing is kept. The console does
    /// not start in that case.
    pub fn at(data_dir: &Path) -> Arc<Db> {
        Db::open(data_dir).unwrap_or_else(|e| {
            eprintln!("indra: {}. Nothing of this run is kept.", e);
            let conn = Connection::open_in_memory().expect("SQLite in memory");
            let db = Db::set_up(conn, Path::new(""), PathBuf::new());
            Arc::new(db.expect("an empty database"))
        })
    }

    /// As another program would open it.
    #[cfg(test)]
    pub fn another(data_dir: &Path) -> Arc<Db> {
        let path = data_dir.join(FILE);
        let conn = Connection::open(&path).unwrap();
        Arc::new(Db::set_up(conn, data_dir, path).unwrap())
    }

    fn set_up(conn: Connection, dir: &Path, path: PathBuf) -> Result<Db, String> {
        conn.busy_timeout(std::time::Duration::from_secs(15))
            .map_err(|e| e.to_string())?;
        conn.set_prepared_statement_cache_capacity(64);
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
            .map_err(|e| e.to_string())?;
        let db = Db {
            path,
            conn: Mutex::new(conn),
        };
        db.migrate(dir)?;
        Ok(db)
    }

    fn migrate(&self, dir: &Path) -> Result<(), String> {
        let version = |c: &Connection| -> Result<i64, String> {
            c.query_row("PRAGMA user_version", [], |r| r.get(0))
                .map_err(|e| e.to_string())
        };
        let newer = |v: i64| match v > VERSION {
            true => Err("a newer indra made it: update this one".to_string()),
            false => Ok(v),
        };
        if newer(version(&self.lock())?)? == VERSION {
            return Ok(());
        }
        self.write(|t| {
            // Another program may have made it meanwhile.
            if newer(version(t)?)? == VERSION {
                return Ok(());
            }
            t.execute_batch(SCHEMA).map_err(er)?;
            if !dir.as_os_str().is_empty() {
                import(t, dir)?;
            }
            t.pragma_update(None, "user_version", VERSION).map_err(er)
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Several reads that see the same moment.
    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
        let mut c = self.lock();
        let t = c.transaction().map_err(er)?;
        f(&t)
    }

    /// Several changes: all of them happen, or none. Never call the database
    /// again from inside.
    pub fn write<T>(&self, f: impl FnOnce(&Transaction) -> Result<T, String>) -> Result<T, String> {
        let mut c = self.lock();
        let t = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(er)?;
        let out = f(&t)?;
        t.commit().map_err(er)?;
        Ok(out)
    }

    // ---- rows -------------------------------------------------------------------------

    /// A record with its list (the field `list`, none: ""), or the default.
    pub fn load<T: DeserializeOwned + Default>(&self, kind: &str, list: &str) -> T {
        let got = self.read(|c| load(c, kind, list));
        match got.and_then(|v| match v {
            None => Ok(T::default()),
            Some(v) => serde_json::from_value(v).map_err(|e| format!("{}: {}", kind, e)),
        }) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("indra: cannot read {}", e);
                T::default()
            }
        }
    }

    /// Save a record; only the entries of its list that changed are written.
    pub fn save<T: Serialize>(&self, kind: &str, list: &str, v: &T) -> Result<(), String> {
        let v = serde_json::to_value(v).map_err(|e| e.to_string())?;
        self.write(|t| save(t, kind, list, v))
    }

    /// The newest `max` rows of a kind (by `pos`), oldest of them first.
    pub fn newest<T: DeserializeOwned>(&self, kind: &str, max: usize) -> Vec<T> {
        let got = self.read(|c| {
            let mut q = c
                .prepare_cached("SELECT body FROM row WHERE kind = ?1 ORDER BY pos DESC LIMIT ?2")
                .map_err(er)?;
            let rows = q
                .query_map(params![kind, max as i64], |r| r.get::<_, String>(0))
                .map_err(er)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(er)
        });
        let rows = got.unwrap_or_else(|e| {
            eprintln!("indra: cannot read {}: {}", kind, e);
            vec![]
        });
        rows.iter()
            .rev()
            .filter_map(|b| serde_json::from_str(b).ok())
            .collect()
    }

    pub fn put<T: Serialize>(&self, kind: &str, id: &str, pos: u64, v: &T) -> Result<(), String> {
        let body = serde_json::to_string(v).map_err(|e| e.to_string())?;
        self.write(|t| put(t, kind, id, pos, &body))
    }

    pub fn remove(&self, kind: &str, id: &str) -> Result<(), String> {
        self.write(|t| {
            t.execute(
                "DELETE FROM row WHERE kind = ?1 AND id = ?2",
                params![kind, id],
            )
            .map_err(er)?;
            Ok(())
        })
    }

    /// The next number of a kind: never one another program got, and above
    /// `used`.
    pub fn next_id(&self, kind: &str, used: u64) -> Result<u64, String> {
        self.write(|t| {
            t.query_row(
                "INSERT INTO counter (kind, last) VALUES (?1, ?2 + 1)
                 ON CONFLICT (kind) DO UPDATE SET last = max(last, ?2) + 1 RETURNING last",
                params![kind, used as i64],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n as u64)
            .map_err(er)
        })
    }

    // ---- for `indra db` ---------------------------------------------------------------

    /// How many there are of each kind: nodes, edges and rows.
    pub fn counts(&self) -> Result<[BTreeMap<String, i64>; 3], String> {
        self.read(|c| {
            let count = |sql: &str| -> Result<BTreeMap<String, i64>, String> {
                let mut q = c.prepare(sql).map_err(er)?;
                let rows = q
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(er)?;
                rows.collect::<Result<_, _>>().map_err(er)
            };
            Ok([
                count("SELECT kind, count(*) FROM node GROUP BY kind")?,
                count("SELECT rel, count(*) FROM edge GROUP BY rel")?,
                count("SELECT kind, count(*) FROM row GROUP BY kind")?,
            ])
        })
    }

    /// A copy in one file, also while the console runs. Never over a file
    /// that is there.
    pub fn backup(&self, to: &Path) -> Result<(), String> {
        if std::fs::symlink_metadata(to).is_ok() {
            return Err(format!("{} exists already", to.display()));
        }
        let name = to.to_str().ok_or("the file's name is not valid text")?;
        owner_only(to).map_err(|e| format!("{}: {}", to.display(), e))?;
        self.lock()
            .execute("VACUUM INTO ?1", [name])
            .map_err(er)
            .map(|_| ())
    }

    /// Everything as JSON, for other tools.
    pub fn export(&self) -> Result<Value, String> {
        self.read(|c| {
            let all = |sql: &str, cols: &[&str]| -> Result<Vec<Value>, String> {
                let mut q = c.prepare(sql).map_err(er)?;
                let rows = q
                    .query_map([], |r| {
                        let mut o = serde_json::Map::new();
                        for (i, k) in cols.iter().enumerate() {
                            let t: String = r.get(i)?;
                            let v = match *k {
                                "props" | "body" => serde_json::from_str(&t).unwrap_or(Value::Null),
                                _ => Value::String(t),
                            };
                            o.insert(k.to_string(), v);
                        }
                        Ok(Value::Object(o))
                    })
                    .map_err(er)?;
                rows.collect::<Result<_, _>>().map_err(er)
            };
            Ok(json!({
                "version": VERSION,
                "nodes": all("SELECT id, kind, label, props FROM node ORDER BY id", &["id", "kind", "label", "props"])?,
                "edges": all("SELECT src, rel, dst, props FROM edge ORDER BY src, rel, dst", &["src", "rel", "dst", "props"])?,
                "rows": all("SELECT kind, id, body FROM row ORDER BY kind, pos, id", &["kind", "id", "body"])?,
            }))
        })
    }
}

/// A state, one of a few fixed words. (A name for the type, because serde
/// wants to borrow a plain `&'static str` from what it reads.)
pub type Word = &'static str;

/// A state read back from the database as the fixed text the code compares
/// with. An unknown one (from another version) counts as failed.
pub fn word(s: &str) -> &'static str {
    [
        "waiting",
        "queued",
        "running",
        "succeeded",
        "skipped",
        "cancelled",
        "planning",
        "review",
        "done",
        "wrap-up",
        "stopped",
    ]
    .into_iter()
    .find(|w| *w == s)
    .unwrap_or("failed")
}

/// `#[serde(deserialize_with)]` for such a state.
pub fn de_word<'de, D: serde::Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
    <String as serde::Deserialize>::deserialize(d).map(|s| word(&s))
}

pub fn de_word_opt<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<&'static str>, D::Error> {
    <Option<String> as serde::Deserialize>::deserialize(d).map(|s| s.map(|s| word(&s)))
}

/// Make the file before SQLite does, so that only its owner can read it (the
/// files SQLite puts beside it get the same permissions).
fn owner_only(path: &Path) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path).map(|_| ())
}

// ---- the command ---------------------------------------------------------------------------

#[derive(clap::Args)]
pub struct DbArgs {
    #[command(subcommand)]
    cmd: DbCmd,
}

#[derive(clap::Subcommand)]
enum DbCmd {
    /// Where the database is, and what is in it
    Info,
    /// A copy in one file, also while the console runs (it never overwrites)
    Backup { file: PathBuf },
    /// Everything as JSON, on standard output
    Export,
}

pub fn run(a: DbArgs) -> Result<std::process::ExitCode, String> {
    let data = crate::paths::data_dir();
    if !data.is_dir() {
        return Err(format!(
            "there is nothing in {} yet: run `indra serve` first",
            data.display()
        ));
    }
    let db = Db::open(&data)?;
    match a.cmd {
        DbCmd::Info => {
            let size = db.read(|c| {
                c.query_row(
                    "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(er)
            })?;
            println!("{} ({} KB)", db.path.display(), size / 1024);
            let titles = ["graph, nodes", "graph, edges", "records"];
            for (title, counts) in titles.iter().zip(db.counts()?) {
                println!("\n{}", title);
                for (kind, n) in counts {
                    println!("  {:7}  {}", n, kind);
                }
            }
        }
        DbCmd::Backup { file } => {
            db.backup(&file)?;
            println!(
                "saved {}. It holds findings and sessions: keep it as private as they are.",
                file.display()
            );
        }
        DbCmd::Export => {
            use std::io::Write;
            let text = serde_json::to_string_pretty(&db.export()?).map_err(|e| e.to_string())?;
            writeln!(std::io::stdout(), "{}", text).map_err(|e| e.to_string())?;
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

// ---- inside a transaction ----------------------------------------------------------------

pub fn get(c: &Connection, kind: &str, id: &str) -> Result<Option<String>, String> {
    c.prepare_cached("SELECT body FROM row WHERE kind = ?1 AND id = ?2")
        .and_then(|mut q| q.query_row(params![kind, id], |r| r.get(0)).optional())
        .map_err(er)
}

pub fn put(c: &Connection, kind: &str, id: &str, pos: u64, body: &str) -> Result<(), String> {
    c.prepare_cached(
        "INSERT INTO row (kind, id, pos, body) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (kind, id) DO UPDATE SET pos = excluded.pos, body = excluded.body
         WHERE pos <> excluded.pos OR body <> excluded.body",
    )
    .and_then(|mut q| q.execute(params![kind, id, pos as i64, body]))
    .map_err(er)?;
    Ok(())
}

/// The rows of a kind in order: id and body.
pub fn rows(c: &Connection, kind: &str) -> Result<Vec<(String, String)>, String> {
    let mut q = c
        .prepare_cached("SELECT id, body FROM row WHERE kind = ?1 ORDER BY pos, id")
        .map_err(er)?;
    let rows = q
        .query_map([kind], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(er)?;
    rows.collect::<Result<_, _>>().map_err(er)
}

/// The kind of the rows that hold a record's list.
fn entries(kind: &str, list: &str) -> String {
    format!("{}/{}", kind, list)
}

fn load(c: &Connection, kind: &str, list: &str) -> Result<Option<Value>, String> {
    let Some(body) = get(c, kind, "")? else {
        return Ok(None);
    };
    let mut v: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    if !list.is_empty() {
        let all = rows(c, &entries(kind, list))?;
        let all: Result<Vec<Value>, _> = all.iter().map(|(_, b)| serde_json::from_str(b)).collect();
        v[list] = Value::Array(all.map_err(|e| e.to_string())?);
    }
    Ok(Some(v))
}

fn save(t: &Transaction, kind: &str, list: &str, mut v: Value) -> Result<(), String> {
    if !list.is_empty() {
        let all = match v.as_object_mut().and_then(|o| o.remove(list)) {
            Some(Value::Array(a)) => a,
            _ => vec![],
        };
        let kind = entries(kind, list);
        let mut kept = HashSet::new();
        for (i, x) in all.iter().enumerate() {
            let id = match &x["id"] {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => format!("#{}", i),
            };
            put(t, &kind, &id, i as u64, &x.to_string())?;
            kept.insert(id);
        }
        for (id, _) in rows(t, &kind)? {
            if !kept.contains(&id) {
                t.execute(
                    "DELETE FROM row WHERE kind = ?1 AND id = ?2",
                    params![kind, id],
                )
                .map_err(er)?;
            }
        }
    }
    put(t, kind, "", 0, &v.to_string())
}

/// Add a node, or change it.
pub fn node(
    c: &Connection,
    id: &str,
    kind: &str,
    label: &str,
    props: &Value,
) -> Result<(), String> {
    c.prepare_cached(
        "INSERT INTO node (id, kind, label, props) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (id) DO UPDATE SET label = excluded.label, props = excluded.props
         WHERE label <> excluded.label OR props <> excluded.props",
    )
    .and_then(|mut q| q.execute(params![id, kind, label, props.to_string()]))
    .map_err(er)?;
    Ok(())
}

/// Add an edge, or change what it says.
pub fn link(c: &Connection, src: &str, rel: &str, dst: &str, props: &Value) -> Result<(), String> {
    c.prepare_cached(
        "INSERT INTO edge (src, rel, dst, props) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (src, rel, dst) DO UPDATE SET props = excluded.props",
    )
    .and_then(|mut q| q.execute(params![src, rel, dst, props.to_string()]))
    .map_err(er)?;
    Ok(())
}

/// Take away a node's edges of one relation.
pub fn unlink(c: &Connection, src: &str, rel: &str) -> Result<(), String> {
    c.prepare_cached("DELETE FROM edge WHERE src = ?1 AND rel = ?2")
        .and_then(|mut q| q.execute([src, rel]))
        .map_err(er)?;
    Ok(())
}

// ---- an older indra's files ----------------------------------------------------------------

/// Read the JSON files of an older indra into a new database. One that cannot
/// be read is left out, and said: it stays where it is.
fn import(t: &Transaction, dir: &Path) -> Result<(), String> {
    let read = |p: &Path| -> Option<Value> {
        let text = std::fs::read_to_string(p).ok()?;
        serde_json::from_str(&text)
            .map_err(|e| {
                eprintln!(
                    "indra: {} cannot be read ({}), so it is not in the new database",
                    p.display(),
                    e
                )
            })
            .ok()
    };
    for (file, kind, list) in OLD_FILES {
        if let Some(v) = read(&dir.join(file)) {
            save(t, kind, list, v)?;
        }
    }
    if let Some(Value::Object(all)) = read(&dir.join("findings.json")) {
        for (id, r) in all {
            crate::deck::api_findings::import(t, &id, r)?;
        }
    }
    let sessions = std::fs::read_dir(dir.join("logs").join("sessions"));
    for p in sessions.into_iter().flatten().flatten().map(|e| e.path()) {
        // `<started>-<id>.json`
        let Some(name) = p.file_stem().and_then(|n| n.to_str()) else {
            continue;
        };
        let started = name.split('-').next().and_then(|s| s.parse::<u64>().ok());
        if let (true, Some(started)) = (p.extension().is_some_and(|x| x == "json"), started) {
            if let Some(v) = read(&p) {
                put(t, "session", name, started, &v.to_string())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    pub fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("indra-db-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Data {
        next: u64,
        items: Vec<Value>,
    }

    #[test]
    fn a_record_keeps_its_order_and_loses_what_was_removed() {
        let d = dir("rows");
        let db = Db::open(&d).unwrap();
        let empty: Data = db.load("x", "items");
        assert_eq!(empty, Data::default());
        let mut v = Data {
            next: 4,
            items: vec![
                json!({ "id": 3, "t": "c" }),
                json!({ "id": 1, "t": "a" }),
                json!({ "id": "k", "t": "b" }),
            ],
        };
        db.save("x", "items", &v).unwrap();
        assert_eq!(db.load::<Data>("x", "items"), v);
        v.items.remove(0);
        v.items.reverse();
        db.save("x", "items", &v).unwrap();
        drop(db);
        let db = Db::open(&d).unwrap();
        assert_eq!(db.load::<Data>("x", "items"), v);
        // Numbers go up, also past the ones used before.
        assert_eq!(db.next_id("n", 0).unwrap(), 1);
        assert_eq!(db.next_id("n", 7).unwrap(), 8);
        assert_eq!(db.next_id("n", 0).unwrap(), 9);
        // A change that fails half way changes nothing.
        let e: Result<(), String> = db.write(|t| {
            put(t, "y", "1", 0, "{}")?;
            Err("no".into())
        });
        assert!(e.is_err());
        assert!(db.newest::<Value>("y", 9).is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                assert_eq!(e.metadata().unwrap().permissions().mode() & 0o077, 0);
            }
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_backup_is_a_whole_database_and_never_overwrites() {
        let d = dir("backup");
        let db = Db::open(&d).unwrap();
        db.put("x", "1", 0, &json!({ "a": 1 })).unwrap();
        let copy = d.join("copy").join(FILE);
        std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
        db.backup(&copy).unwrap();
        assert!(db.backup(&copy).unwrap_err().contains("exists already"));
        let again = Db::open(copy.parent().unwrap()).unwrap();
        assert_eq!(again.newest::<Value>("x", 5), vec![json!({ "a": 1 })]);
        assert_eq!(again.export().unwrap()["rows"][0]["body"]["a"], 1);
        // One from a newer indra is not touched.
        again
            .lock()
            .pragma_update(None, "user_version", VERSION + 1)
            .unwrap();
        drop(again);
        let e = Db::open(copy.parent().unwrap()).err().unwrap();
        assert!(e.contains("newer indra"), "{}", e);
        drop(db);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_older_indras_files_are_read_once_and_kept() {
        let d = dir("import");
        let w = |p: &str, t: &str| {
            let p = d.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        };
        w(
            "board.json",
            r#"{"next": 3, "items": [{"id": 2, "title": "b"}, {"id": 1, "title": "a"}]}"#,
        );
        w("accounts.json", "{ not json");
        w("installed.json", r#"[{"id": 1}]"#);
        w(
            "findings.json",
            r#"{"f-1": {"state": "fixing", "owner": "Web", "ticket": {"connector": "j", "kind": "jira", "key": "SEC-1"}}}"#,
        );
        w("logs/sessions/170-4.json", r#"{"id": 4}"#);
        w("logs/sessions/90-2.json", r#"{"id": 2}"#);
        let db = Db::open(&d).unwrap();
        let b: Data = db.load("board", "items");
        assert_eq!((b.next, b.items[0]["title"].as_str()), (3, Some("b")));
        assert_eq!(db.load::<Value>("accounts", ""), Value::Null);
        assert_eq!(db.load::<Value>("installed", "")[0]["id"], 1);
        assert_eq!(
            db.newest::<Value>("session", 5),
            [json!({ "id": 2 }), json!({ "id": 4 })]
        );
        let [nodes, edges, rows] = db.counts().unwrap();
        assert_eq!((nodes["team"], nodes["ticket"], rows["finding"]), (1, 1, 1));
        assert_eq!((edges["owned_by"], edges["tracked_by"]), (1, 1));
        drop(db);
        // Not read again: the database has what happened since.
        w("installed.json", r#"[{"id": 9}]"#);
        let db = Db::open(&d).unwrap();
        assert_eq!(db.load::<Value>("installed", "")[0]["id"], 1);
        assert!(d.join("board.json").is_file() && d.join("accounts.json").is_file());
        drop(db);
        let _ = std::fs::remove_dir_all(&d);
    }
}
