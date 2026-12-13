---
name: sh-kb-file-upload
description: "Knowledge base for finding unrestricted/insecure file upload - uploads that allow dangerous file types, execution in the upload dir, path control over the stored name, or missing content validation, leading to RCE, XSS, or overwrite. Use when hunting file-upload issues. CWE-434/436/616, OWASP A04/A05:2021."
---

# Unrestricted File Upload - Hunter Knowledge Base

Uploads become dangerous when the app trusts the client-provided type/name, stores files where they can be
executed or served, or skips content validation. Worst case: upload a web shell and get RCE.

## What to hunt
- **Executable upload + reachable path** (CWE-434): uploading `.php`/`.jsp`/`.aspx`/`.py` (or a bypass
  variant) into a directory the web server executes -> RCE.
- **Type/extension trust**: validating only the client `Content-Type` or extension (spoofable); no
  server-side content/magic-byte check.
- **Path control over stored name**: attacker sets the filename/path (traversal `../`, overwrite of an
  existing file, null byte, double extension `shell.php.jpg`, trailing dot/space, case tricks, NTFS
  Alternate Data Stream `shell.asp:.jpg`, or a name like `shell.p.phphp` that becomes `shell.php` after a
  single-pass, non-recursive strip of a blacklisted extension).
- **Upload-then-validate race window**: the app writes the file to a web-reachable path first and deletes
  it afterward if validation fails - an attacker who requests the file fast enough (or repeatedly re-uploads
  to widen the window) can get it executed before it's removed.
- **Content-driven XSS / SVG / HTML / polyglot**: uploading `.svg`/`.html` served inline on the app origin
  -> stored XSS; image polyglots; `.xml`-backed formats -> XXE.
- **Missing limits**: no size/rate limit -> DoS; zip-bomb; decompression bombs.
- **Metadata/EXIF or antivirus gaps**; server-side image processing (ImageMagick "ImageTragick") RCE.
- **Archive handling**: zip/tar extraction that joins entry names to a target dir without resolving and checking
  the result stays inside it (zip-slip); symlink entries that point outside and are written through later;
  unbounded expansion size or entry count.
- **Document/format parsers**: office/PDF/XML-backed uploads parsed server-side (XXE, SSRF through external
  references, formula injection in CSV/XLSX that is later opened by staff), image libs fetching remote URLs
  from SVG/MVG/PDF content, video/thumbnail tools invoked on the file.
- **Import-by-URL and presigned flows**: server fetches a user-supplied URL and stores it (SSRF plus type bypass);
  presigned S3/GCS upload URLs that let the client choose key, content-type or size (path/prefix not pinned,
  overwrites other users' objects, `text/html` served from the app bucket domain).
- **Serving side**: `Content-Type` derived from the extension or from the user's declared type; no `nosniff`;
  inline disposition for user content; download-by-name routes that accept `../` (traversal read); upload dir
  shared across tenants with guessable names (access-control gap).
- **Missing-check bugs**: upload endpoint with no authentication or no ownership check on the target record;
  avatar/attachment replacement of another user's file by id; "chunked" or resumable upload APIs that apply
  validation to the first chunk only or trust a client-sent final filename on completion.

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`.

1. **Find every upload handler.**
   `G 'request\.files|request\.FILES|UploadFile|MultipartFile|multer|formidable|busboy|move_uploaded_file|\$_FILES|IFormFile|FormFile\(|ParseMultipartForm|has_one_attached|store\(|storeAs\(|\.save\(|putObject|upload_fileobj|presigned|createPresignedPost' .`
   One work-list row per handler: `file:line`, route.
2. **Fill five cells per handler,** each with the line that proves it or the word `none`:
   - **type check**: extension allowlist / content sniffing with a library / `Content-Type` header only / none;
   - **stored name**: server-generated / client name after sanitizing (`secure_filename`, `basename`) / client name as sent;
   - **stored extension**: fixed or from an allowlist / taken from the client name;
   - **location**: outside the web root or object storage / under a folder the app or web server serves;
   - **limits**: size and count limit / none.
3. **How is it served back?** Find the download or static route for that location. Write the origin (same as
   the app, or a separate domain), `Content-Type` source (fixed, guessed from extension, client-supplied),
   `Content-Disposition` (attachment or inline), and whether `X-Content-Type-Options: nosniff` is set.
4. **Can the stored file run?** Read the server config for the upload folder if present in the repo
   (`nginx.conf`, `.htaccess`, `web.config`, Dockerfile, framework static settings): are script handlers
   (`.php`, `.jsp`, `.aspx`, CGI) mapped there?
5. **What reads the file later (second-order)?** Follow the stored path to its readers: image resize, PDF or
   office conversion, archive extraction, XML or CSV import, antivirus, admin preview. Each reader that parses
   the content is a row for the matching class (`path-traversal` for archives, `xxe` for XML, `injection` for
   converters called through a shell, `ssrf` for import by URL).
6. **Missing checks.** Can one user overwrite another user's file (same name, no per-user prefix)? Does the
   replace or delete route check ownership (`access-control`)? Do resumable, chunked or presigned flows apply
   the same checks as the simple upload?
7. **Variants and ledger.** For each candidate, check every other upload handler and every other file type
   the same handler accepts. Write one `attempts.md` block per handler, including clean ones.

## Finding or not (decision table)

Take the first row that matches.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | Extension from the client, stored under a folder where a script handler runs (step 4) | candidate, 80+ |
| 2 | Client file name used in the path as sent (no `basename` or `secure_filename`) | not filed by this class: outcome `-> other class: path-traversal` and a ledger note `for path-traversal: <file>:<line> ...` (file it here, 80+, only when `path-traversal` is not in `scope.json` `classes`) |
| 3 | Type check is `Content-Type` header only or none, file served inline from the app's own origin | candidate, 80+ when the stored extension comes from the client, 50 to 79 otherwise |
| 4 | SVG or HTML accepted and served inline from the app's own origin | candidate, 80+ |
| 5 | Archive, XML or document handed to a parser or converter after upload | candidate in the matching class, per that KB |
| 6 | No size or count limit and nothing else wrong | not a finding: write `- hardening: <one sentence> (<file>:<line>)` in the ledger block |
| 7 | Server-generated name, extension from an allowlist, stored outside the web root or in object storage, served as attachment or from a separate origin | clean (name the lines) |
| 8 | Extension allowlist plus content check with a library, name sanitized, folder cannot run scripts | clean (name the lines) |
| 9 | Server config for the upload folder is not in the repository and rows 2 to 4 do not match | inconclusive: needs the web server config |
| 10 | Otherwise | inconclusive: say which cell of step 2 is empty |

Name the executor or the reader in every finding: "upload accepted" alone is not a finding.

## Worked example

`app/avatars.py` and `app/documents.py`:

```python
# app/avatars.py
10  @bp.route("/avatar", methods=["POST"])
11  def upload_avatar():
12      f = request.files["avatar"]
13      if not f.mimetype.startswith("image/"):
14          abort(400)
15      f.save(os.path.join("static/avatars", f.filename))
16      return redirect("/profile")

# app/documents.py
20  ALLOWED = {"pdf", "png", "jpg"}
21  def store_document(f):
22      ext = f.filename.rsplit(".", 1)[-1].lower()
23      if ext not in ALLOWED:
24          abort(400)
25      name = f"{uuid.uuid4().hex}.{ext}"
26      f.save(os.path.join(PRIVATE_UPLOAD_DIR, name))
```

- `upload_avatar`: type check `Content-Type header only` (line 13); stored name `client name as sent` (line 15);
  extension `from the client`; location `static/`, served by the app; limits `none`. Step 3: same origin,
  type guessed from the extension, inline. Rows 2 and 3 match: candidate, 80+. A pattern matcher sees the
  `image/` check and passes it.
- `store_document`: allowlist (line 23), server-generated name (line 25), private folder. Row 7: clean.

```json
{"id": "SH-FILE-UPLOAD-001", "class": "file-upload", "title": "Avatar upload keeps the client file name and extension under a folder served by the app", "severity": "high", "cwe": ["CWE-434"], "owasp": ["A04:2021-Insecure Design"], "file": "app/avatars.py", "line": 15, "source": "app/avatars.py:12 uploaded file and its client-supplied filename", "sink": "app/avatars.py:15 file written to static/avatars/ under the client's name", "data_flow": [{"file": "app/avatars.py", "line": 12, "note": "f = request.files['avatar']: content and filename are attacker-controlled"}, {"file": "app/avatars.py", "line": 13, "note": "only f.mimetype is checked, a header the client sets"}, {"file": "app/avatars.py", "line": 15, "note": "saved as static/avatars/<f.filename>: extension and name kept, no secure_filename"}], "why_it_matters": "A user can store an HTML or SVG file on the application's own origin, which runs script in other users' sessions when opened, and can overwrite other users' avatars.", "payload": "POST /avatar with filename=x.html, Content-Type: image/png, body <script>alert(document.domain)</script>", "mitigation": "Generate the stored name on the server (uuid plus an extension from an allowlist), check the content with an image library, and serve uploads from a separate origin with Content-Disposition: attachment.", "evidence": "app/avatars.py:13\n    if not f.mimetype.startswith(\"image/\"):\napp/avatars.py:15\n    f.save(os.path.join(\"static/avatars\", f.filename))\nNot checked: web server config for static/ (whether .php or other handlers are mapped there).", "confidence": 80, "status": "candidate"}
```

```
## [file-upload] app/documents.py store_document - run-20260101-000000 #2
- technique: five-cell table per upload handler, then how the file is served
- scope: app/documents.py store_document
- result: clean
- notes: extension allowlist at app/documents.py:23, uuid name at :25, stored in PRIVATE_UPLOAD_DIR
```

## Severity for this class

| What the stored file does | Severity |
|---|---|
| Runs as code on the server (script handler, template, overwrite of code or config) | critical |
| Script in other users' browsers on the app origin (HTML, SVG), overwrite of other users' files | high |
| Triggers a parser bug class (archive traversal, XXE) | per that class |
| Storage exhaustion, wrong content type with download-only serving | medium or low |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sinks / patterns (grep targets)
Upload handlers and where they write: `request.files`, `MultipartFile`, `multer`, `formidable`,
`move_uploaded_file`, `save(`/`saveAs(`, `fs.writeFile(uploadPath)`, `os.path.join(upload_dir, filename)`,
`secure_filename` (Flask - check it's actually used), `Content-Type` checks, extension allowlist/denylist.
Also how the file is later **served** (static route over the upload dir) or **processed** (image libs).
Per stack, check what actually enforces the name/type:
- **Python**: Flask `secure_filename` strips path parts but a result of `""` or an extension-only name still needs
  handling; Django `FileField` + `upload_to` (user name still used unless renamed), `FileExtensionValidator` checks the
  name only, `ImageField` only runs Pillow `verify()`; FastAPI `UploadFile.filename` is client-controlled.
- **JS/TS**: `multer` `diskStorage` `filename` callback returning `file.originalname`; `fileFilter` checking
  `mimetype` (client-supplied); `formidable` `keepExtensions` with a user-controlled path; `express-fileupload`
  `useTempFiles` and `mv(path)` with the raw name; Next.js route handlers writing `formData` file names to disk.
- **Java/Spring**: `MultipartFile.getOriginalFilename()` joined to a path (can contain separators on some stacks),
  `transferTo`, `Files.copy(in, root.resolve(name))`; Tomcat serving the upload dir with JSP handling enabled.
- **PHP/Laravel**: `$_FILES['f']['name']`/`['type']` (client-supplied), `move_uploaded_file` into the webroot;
  Laravel `$request->file()->getClientOriginalName()`/`getClientOriginalExtension()` vs `hashName()`/`extension()`
  (server-guessed), `storeAs` with a user name; `mimes:` rule guesses from content, not a guarantee of safety.
- **Ruby/Rails**: Active Storage `content_type` from the client and inline serving of `text/html`/`svg`; CarrierWave
  with no `extension_allowlist`; Paperclip-style content-type spoofing.
- **Go**: `header.Filename` into `filepath.Join(dir, name)`; `http.DetectContentType` only sniffs 512 bytes.
- **C#/ASP.NET**: `IFormFile.FileName` joined with `Path.Combine` (an absolute second argument discards the first),
  `ContentType` checks, files saved under `wwwroot`.

## Variant hunting
Once one weak upload is found: grep every other upload entry point (same grep as above) and compare their validators; find the shared validator or storage helper and every caller;
check sibling features (avatar, attachment, import, logo, theme, plugin/package upload, backup restore, bulk CSV)
and API-version or mobile twins; check admin-only uploads that a lower role can reach; check copy-pasted extension
lists for missing interpreter extensions or for case-sensitivity bugs in the comparison.

## Payloads / PoC
- Web shell: `shell.php` with `<?php system($_GET['c']); ?>` if PHP execution reachable; `.jsp`/`.aspx` equiv.
- Bypasses: double extension `shell.php.jpg`, null byte `shell.php%00.jpg`, case `shell.PhP`, trailing
  dot/space `shell.php.`, spoofed `Content-Type: image/png` with PHP body, magic-byte prefix + code,
  alternative interpreter extensions often missing from blacklists (`.phtml`, `.php5`, `.pht`, `.shtml`,
  `.asp;.aspx`), URL-encoded extension `exploit%2Ephp`, polyglot image+payload files (e.g. built with
  ExifTool) that pass magic-byte/dimension checks.
- Stored XSS: upload `poc.svg` containing `<script>...</script>` or `poc.html`, served inline.
- Traversal/overwrite: filename `../../app/config.py` (zip-slip for archives).
- PoC: upload the file, then request its served URL and observe execution/script/overwrite.

## False-positive filters
- Server-side **content** validation (magic bytes / re-encode image) **and** an extension **allowlist**
  (not denylist), with a server-generated random stored name (client name discarded).
- Uploads stored outside the webroot / on object storage with `Content-Disposition: attachment` and a
  non-executing content-type, served from a separate origin/domain.
- Size/count/rate limits enforced; archives validated before extraction.
- The upload dir is on a host/path where nothing is executed and the web server only serves static types; a
  bypassed extension then yields stored content only, so rate it by what that content can do (XSS if served inline
  on the app origin, overwrite, DoS), not as RCE.
- Real evidence of a finding: attacker controls the stored name or type, the validation can be shown to be
  absent or bypassable, and the file is reachable by an executor (web server, parser, worker, privileged viewer).
  State which executor. A denylist alone, or client-side checks alone, is a finding only when that reach exists.
- Validation happens **before** the file is written to any web-reachable path (no upload-then-delete-on-fail
  race window).
- Per-directory config overrides disabled (Apache `AllowOverride None`, IIS handler mappings locked) so a
  smuggled `.htaccess`/`web.config` in the upload dir can't grant execution; on Windows, 8.3 short-filename
  generation disabled (`fsutil behavior set disable8dot3 1`) so a blocked long name can't be reached via its
  short alias.

## Detection signals (for defenders)
- **Logs needed**: web/proxy/WAF logs with method, path, `Content-Type` of the request and response, multipart
  filename (if logged), request size, status; application upload audit log (user, original and stored name, size,
  detected type); web server access logs for the upload dir; EDR process and file-write events on the host.
- **Attempts**: one source uploading many files with varied or double extensions, interpreter extensions, or names
  containing `../`, `%00`, `;`, or alternate-stream markers; mismatch between declared `Content-Type` and
  detected content; repeated rapid upload then request of the same path (race attempts); upload followed
  immediately by 404/403 then retries.
- **Success**: a file in an upload or static directory later requested with query parameters and a 200 where
  other files in that directory are only fetched plainly; web server or app runtime process spawning a shell or
  interpreter (`sh`, `cmd.exe`, `powershell.exe`, `whoami`, `curl`); new script-type files written under the
  webroot by the web server user; server-side image/convert tools (e.g. `convert`, `gs`, `ffmpeg`) spawning
  children; outbound connections from the web tier to new hosts after an upload.
- **Behaviour detection ideas**: (1) file-create events for executable/script extensions under web-served
  directories by the web server account, joined to an inbound upload request; (2) web server parent process
  starting a shell or system-recon command, regardless of the file name used.
- **ATT&CK**: T1190 (Exploit Public-Facing Application), T1505.003 (Server Software Component: Web Shell),
  T1059 (Command and Scripting Interpreter) for execution afterwards.

## CWE / OWASP / severity
CWE-434 (unrestricted upload), CWE-436 (interpretation conflict), CWE-616. OWASP A04/A05:2021.
Upload->RCE -> **critical**; stored XSS via upload -> high; overwrite/DoS -> per impact.

## Chaining hints
Upload web shell -> RCE -> `secrets`/lateral (chain terminus); SVG/HTML upload -> stored `xss` -> admin
takeover; filename control -> `path-traversal` overwrite; XML-backed upload -> `xxe`; feeds `injection`
(processing the file with a shell).

## Mitigation
Allowlist expected extensions **and** validate content (magic bytes / re-encode images) *before* the file
touches any web-reachable path; discard the client filename and generate a random server-side name; store
outside the webroot or on object storage served from a separate origin with `Content-Disposition: attachment`
and a safe content-type; disable per-directory config overrides and short-filename generation; enforce
size/count/rate limits; scan for malware; keep image-processing libraries patched.
