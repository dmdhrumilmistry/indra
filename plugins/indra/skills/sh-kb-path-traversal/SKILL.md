---
name: sh-kb-path-traversal
description: "Knowledge base for finding path/directory traversal and local/remote file inclusion - user-controlled paths reaching filesystem or include operations, enabling arbitrary file read/write or code inclusion. Use when hunting traversal/LFI/RFI, zip-slip, or unsafe path joins. CWE-22/23/98, OWASP A01:2021-Broken Access Control."
---

# Path Traversal & File Inclusion - Hunter Knowledge Base

User-controlled path components reach a filesystem operation without being confined to an intended base
directory, letting an attacker read/write files outside it (`../../etc/passwd`) or include/execute files.

## Sources
Filenames/paths in request params/body/headers, upload filenames, `Content-Disposition`, archive entry
names (zip-slip), template/view/theme/locale names, download/attachment ids that map to paths, catch-all
route segments (`/files/*`, Next `[...slug]`), values stored earlier (second-order: a stored filename or
path later read by a job, export or backup/restore), and paths received from other services or queues.

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`.

1. **Find every file operation that takes a path.**
   `G 'open\(|send_file|send_from_directory|FileResponse|sendFile|res\.download|readFile|writeFile|createReadStream|createWriteStream|unlink|rmtree|os\.remove|shutil\.|new File\(|Files\.(read|write|newInputStream|copy|delete)|FileInputStream|Paths\.get|ioutil\.ReadFile|os\.(Open|ReadFile|Create)|http\.ServeFile|file_get_contents|fopen\(|readfile\(|include|require|File\.(read|open|ReadAll|Delete)|Path\.Combine|send_data|render +file' .`
   One work-list row per hit: `file:line`, read, write, delete, or include.
2. **Find archive extraction.**
   `G 'extractall|extract\(|ZipFile|tarfile|ZipInputStream|getNextEntry|unzip|AdmZip|tar\.x|decompress|Zip::File|ZipArchive|archive/zip|archive/tar' .`
   Each hit is a row with the entry name as the path.
3. **Trace the path argument backwards** to its origin: request value (param, body, header, uploaded file
   name), archive entry name, stored value (database, config written by users), or constant. Write each hop
   as `file:line: what happens`. Rows whose path is built only from constants and server ids are clean.
4. **Note how the path is built.** Copy the line. Mark these traps: `os.path.join(base, x)`,
   `path.resolve(base, x)`, `Path.Combine(base, x)`, `Paths.get(base).resolve(x)` all **discard the base**
   when `x` is absolute; string concatenation keeps the base but allows `../`.
5. **Find the containment check** between building and use, and copy it. It holds only when all three are
   true: (a) the path is canonicalized (`realpath`, `Path.resolve()`, `getCanonicalPath`, `filepath.Clean`
   plus `EvalSymlinks`, `path.resolve`); (b) the result is compared with the canonical base **plus a
   separator**, or with `commonpath`, `is_relative_to`, `Path.relative_to`; (c) the checked string is the one
   that is opened. Write yes or no for a, b and c.
6. **Recognise weak checks** and treat them as absent: `".." in x` on the raw value before URL decoding;
   `replace("../", "")` (nested `....//` survives); `startswith(base)` without a separator (`/data/app` also
   matches `/data/app-secret`); a check on the extension only; `secure_filename` on one component of a
   path that has several.
7. **Second-order paths.** For a path read from the database or a config value, find who writes it. A file
   name stored at upload and used later in `open` is traced from the upload handler.
8. **Includes and templates.** For `include`, `require`, `render file` and template names built from request
   values, the same steps 3 to 5 apply; the impact is code execution.
9. **Variants and ledger.** For each candidate, grep the same base-folder constant and the same helper in all
   files, and compare sibling routes (download, preview, delete, export). Write one `attempts.md` block per
   work-list row, including clean ones.

## Finding or not (decision table)

Take the first row that matches.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | Request value reaches the path, no containment check | candidate, 80+ |
| 2 | Request value reaches the path, the check is one of the weak ones in step 6 | candidate, 80+ |
| 3 | Archive entries written with `extractall` or by joining the entry name, no per-entry check | candidate, 80+ (Python `zipfile` strips `..` itself: use 50 to 79 there and say so; `tarfile` does not) |
| 4 | Request value reaches an `include`, `require` or template path | candidate, 80+ (critical severity) |
| 5 | Stored value reaches the path and its writer does not validate it | candidate, 50 to 79 |
| 6 | Step 5 answers are yes, yes, yes | clean (name the lines) |
| 7 | The request value is converted to an integer or looked up as a key in a server-side map before use | clean (name the line) |
| 8 | A framework helper confines it (`send_from_directory`, `safe_join`, Rails `send_file` with a fixed path, Spring `Resource` under a fixed root with `StringUtils.cleanPath` and a prefix check) | clean (name the helper) |
| 9 | Only the base name is used (`os.path.basename`, `secure_filename`, `filepath.Base`) and the name has one component | clean for traversal (overwrite is a `file-upload` question) |
| 10 | The check is in a helper you could not find | inconclusive: name the helper |
| 11 | Otherwise | inconclusive: say which of a, b, c in step 5 you could not answer |

## Worked example

`app/files.py`:

```python
 9  @bp.route("/attachments")
10  def download_attachment():
11      name = request.args["name"]
12      path = os.path.join(ATTACH_DIR, name)
13      return send_file(path)
14
15  @bp.route("/exports")
16  def export_file():
17      name = request.args["name"]
18      path = os.path.join(EXPORT_DIR, name)
19      real = os.path.realpath(path)
20      base = os.path.realpath(EXPORT_DIR)
21      if not real.startswith(base + os.sep):
22          abort(404)
23      return send_file(real)
```

Both routes match the grep and both look alike in the first three lines. Step 5 separates them:

- `download_attachment`: origin `request.args["name"]` (line 11); built with `os.path.join` (line 12, base is
  discarded for an absolute name); check: none. Row 1: candidate, 80+.
- `export_file`: (a) `realpath` at line 19: yes; (b) compared with `base + os.sep` at line 21: yes; (c)
  `send_file(real)` opens the checked string: yes. Row 6: clean.

```json
{"id": "SH-PATH-TRAVERSAL-001", "class": "path-traversal", "title": "Attachment download joins a request file name to the base folder with no containment check", "severity": "high", "cwe": ["CWE-22"], "owasp": ["A01:2021-Broken Access Control"], "file": "app/files.py", "line": 12, "source": "app/files.py:11 query parameter name of GET /attachments", "sink": "app/files.py:13 send_file(path)", "data_flow": [{"file": "app/files.py", "line": 11, "note": "name = request.args['name']: attacker-controlled, may contain ../ or be absolute"}, {"file": "app/files.py", "line": 12, "note": "os.path.join(ATTACH_DIR, name): an absolute name discards ATTACH_DIR; ../ climbs out of it"}, {"file": "app/files.py", "line": 13, "note": "send_file(path) returns the file; no realpath or prefix check before it"}], "why_it_matters": "A caller can read any file the application user can read, such as configuration with credentials or the application source.", "payload": "GET /attachments?name=../../../../etc/passwd  and  GET /attachments?name=/etc/passwd", "mitigation": "Resolve the path and check containment as export_file does at app/files.py:21: real = os.path.realpath(path); refuse unless real starts with os.path.realpath(ATTACH_DIR) + os.sep.", "evidence": "app/files.py:12\n    path = os.path.join(ATTACH_DIR, name)\napp/files.py:13\n    return send_file(path)\nNot checked: whether the service runs in a container that limits readable files.", "confidence": 90, "status": "candidate"}
```

```
## [path-traversal] app/files.py export_file - run-20260101-000000 #2
- technique: grep file operations, backward trace of the path, a/b/c containment questions
- scope: app/files.py export_file
- result: clean
- notes: realpath at app/files.py:19, prefix check with separator at :21, send_file uses the checked path at :23
```

## Severity for this class

| What the path reaches | Severity |
|---|---|
| Write or overwrite of code, config, cron or key files; include or template path leading to code execution | critical |
| Read of any file the app user can read (secrets, source, keys), without login | critical or high, by what is readable |
| The same, for logged-in users only | high |
| Delete of arbitrary files | high |
| Read confined to one non-sensitive folder, or of files with a fixed harmless extension | medium or low |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sinks (grep targets)
- **Read/write**: `open(`, `readFile`/`readFileSync`, `fs.createReadStream`, `fs.writeFile`, `sendFile`/
  `send_file`, `res.download`, `File(`/`FileInputStream`, `Files.newInputStream`, `new File(base, user)`,
  `Paths.get(..).resolve(user)`, `os.path.join(base, user)`, `Path(base) / user`, `path.join`/`path.resolve`,
  Go `filepath.Join`/`os.Open`/`http.ServeFile`, .NET `Path.Combine`/`File.ReadAllText`/`PhysicalFile`,
  Ruby `File.join`/`send_file`, PHP `file_get_contents`/`fopen`/`readfile`/`move_uploaded_file`/`unlink`.
  Writes and deletes (upload dest, `unlink`, `rm`, rename) matter as much as reads.
- **Include/execute (LFI/RFI)**: PHP `include`/`require`/`include_once` with user input, `virtual()`;
  template engines resolving user-supplied view names (Rails `render file:`/`render params[:x]`, Spring/
  Thymeleaf view names from input, Jinja `get_template(user)`); dynamic `import`/`require(userPath)`;
  Laravel `view($request->v)`; PHP stream wrappers reachable via filesystem functions (`php://`, `phar://`).
- **Archive extraction (zip-slip)**: entry names used without normalizing: Python `tarfile.extractall`
  (3.12+ `filter='data'` mitigates), Java `ZipEntry.getName()`/`TarArchiveEntry` + `new File(dest, name)`,
  Go `archive/zip`/`archive/tar` `f.Name` joined to dest, Node `adm-zip`/`unzipper`/custom `tar` handling,
  .NET `ZipArchiveEntry.FullName`, shell `unzip`/`tar`. Symlink entries followed by a later file entry also escape.
- **Path-join traps that discard the base**: `os.path.join("/base", "/etc/x")`, `Path("/base") / "/etc/x"`,
  `path.resolve(base, "/etc/x")`, `Path.Combine(base, "/etc/x")` and Java `Path.resolve(absolute)` all
  return the absolute second argument. `filepath.Join(base, "../x")` and `path.join` clean `..` and escape.

## Payloads / PoC
- `../../../../etc/passwd`, `..\..\..\..\windows\win.ini` (Windows), `....//....//` (filter bypass),
  URL-encoded `%2e%2e%2f`, double-encoded `%252e%252e%252f`, absolute `/etc/passwd`. `..%5c` and `..;/`
  (servlet path parameter) when a proxy and the app normalize differently. Null byte `%00` is rejected by
  most modern runtimes; do not rely on it.
- Windows extras: drive letters (`C:\`), UNC paths, trailing dots/spaces, alternate data streams (`file::$DATA`).
- LFI to RCE: include a log/upload/`/proc/self/environ` file containing attacker code; PHP wrappers
  `php://filter/convert.base64-encode/resource=index.php` (source disclosure), `data://`, `expect://`.
- Zip-slip: an archive entry named `../../app/config.py` overwriting a real file.
- PoC: request a file outside the base and confirm its contents return.

## Variant hunting
- Grep every use of the same helper (`safe_join`, `getFile`, `resolvePath`) and every caller; check each
  caller applies the helper, since one raw `open()` beside it is the usual miss.
- Sibling endpoints: download vs preview vs thumbnail vs export vs delete vs rename, v1 vs v2, admin tools,
  log viewers, i18n/theme loaders, backup/restore, plugin/template upload.
- Same path-join idiom elsewhere in the repo; copy-pasted upload handlers; both read and write halves of one feature.
- Every archive format handler (zip, tar, jar, apk, docx import) in the repo, not just the first one found.

## False-positive filters
- Path is canonicalized and confined: `realpath`/`Path.resolve` then a base-prefix check with a trailing
  separator (or `relative_to`/`commonpath`), or the framework's safe static-file handler (`send_from_directory`,
  `express.static`, `res.sendFile(name, {root})`, Spring resource handlers with default traversal checks).
- Only a **basename** is used (`os.path.basename(user)`) against a fixed directory, with no `..` reachable.
  On Windows check that the language's basename also splits on backslash.
- The identifier is an opaque id mapped through a DB/allowlist to a server-chosen path (user never supplies path).
- Python `zipfile.extract`/`extractall` strip `..` and absolute components; the risk is `tarfile`, symlinks
  and other languages. Extension-only filters do not stop traversal but may limit impact.
- Evidence for a real finding: the tainted segment reaches the open/write call, no canonical-prefix check,
  and the process can read or write the target. Weak guards that are still bypassable: `startswith(base)`
  with no separator (`/data/uploads` matches `/data/uploads_x`), `replace("../", "")` (nested `....//`),
  checking before URL-decoding or before symlink resolution, extension checks on the unsanitized name.

## CWE / OWASP / severity
CWE-22 (traversal), CWE-23, CWE-98 (RFI), CWE-73 (external control of filename). OWASP A01:2021.
Arbitrary file read of secrets/config -> **high/critical**; write or LFI->RCE -> **critical**.

## Chaining hints
File read -> `secrets` (config/keys/`.env`) -> DB/cloud access; LFI + log poisoning -> RCE; zip-slip write ->
overwrite code/config -> RCE; feeds `access-control` (read other tenants' files).

## Detection signals (for defenders)
- **Web/proxy/WAF logs** (raw URI before normalization, query, status, bytes out): `..`, `%2e%2e`, `%252e`,
  `..%5c`, `..;/` in path or parameter values; sensitive targets in values (`/etc/passwd`, `win.ini`,
  `/proc/self/environ`, `web.config`, `.env`, `php://`). Success looks like a 200 with a body size and content
  type unlike the endpoint's normal output, or one client iterating `../` depth.
- **Application/file audit logs** (auditd, Sysmon file events, EDR file telemetry; need process, path,
  operation): the web/app worker process opening files outside its content directories (`/etc/shadow`,
  `~/.ssh`, `/proc/*/environ`, cloud credential files), or creating files outside the upload directory,
  especially script types (`.php`, `.jsp`, `.aspx`) under a web root or cron/systemd/startup paths.
- **Behavior-based ideas**: (1) alert when a web server process reads a file from a sensitive-path set it
  never read in a baseline window; (2) alert when an upload request is followed by a new executable-type
  file in a served directory within seconds.
- ATT&CK: T1190 Exploit Public-Facing Application; T1083 File and Directory Discovery; T1005 Data from Local
  System; T1552.001 Credentials In Files (config/key theft); T1505.003 Web Shell (write or LFI to webshell).

## Mitigation
Don't build filesystem paths from user input. Map opaque ids to server-controlled paths; if a name is
needed, take only the basename (or generate the name), canonicalize, and enforce a base-directory prefix
check including the separator; reject `..`, absolute paths, and encoded traversal; validate archive entry
names and refuse symlink entries before extraction; never `include` user-controlled paths; run with a
least-privilege filesystem account and a read-only code tree.
