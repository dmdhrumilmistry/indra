---
name: sh-kb-access-control
description: "Knowledge base for finding broken access control - IDOR/BOLA, missing function-level authorization, privilege escalation, and multi-tenant isolation failures. Use when hunting authorization issues or reviewing whether users can access resources/actions they shouldn't. CWE-284/285/639/862/863, OWASP A01:2021-Broken Access Control."
---

# Broken Access Control - Hunter Knowledge Base

The #1 OWASP risk. The app authenticates the user but fails to check whether *this* user may access
*this* resource or perform *this* action. Unlike injection, the bug is usually a **missing or wrong
check**, not a dangerous sink - so hunt by comparing "who can reach this" against "who should".

## Sub-classes
- **IDOR / BOLA** (object-level): `/api/orders/{id}` returns any order because the handler looks up by id
  without checking ownership.
- **Missing function-level authz** (BFLA): an admin-only endpoint has no role check; forced browsing to
  `/admin/*`; a mutating action reachable by a read-only user.
- **Privilege escalation**: user can set their own role/tenant/flags (mass-assignment of `is_admin`),
  or a lower role reaches a higher-role action.
- **Multi-tenant isolation**: queries not scoped by `tenant_id`/`org_id`; one tenant reads another's data.
- **URL-matching / verb bypass**: the authz check binds to one HTTP method or exact path while the route
  handler accepts more - e.g. `POST /admin/deleteUser` is checked but `GET`/`PUT` on the same handler isn't;
  a reverse proxy/framework treats `/ADMIN/deleteUser` (case), `/admin/deleteUser/` (trailing slash), or
  `/admin/deleteUser.anything` (suffix, e.g. Spring's pre-5.3 default `useSuffixPatternMatch`) as a different
  route than the one the gate matches on, but the underlying handler still resolves it. Non-standard
  override headers (`X-Original-URL`, `X-Rewrite-URL`) accepted by some frameworks can also change the
  effective path after the access-control gate has already run.
- **Multi-step process flaws**: authz is enforced on an early step of a wizard/flow but not re-checked on a
  later step; an attacker submits the final step's request directly with the required parameters, skipping
  the gated steps entirely.

- **Indirect object access**: the id is checked on the parent but not the child (`/orgs/{org}/files/{file}` checks
  org membership, then loads `file` by id alone); batch/bulk endpoints (`ids[]=`), exports, report generators,
  GraphQL `node(id)` and nested resolvers, WebSocket/SSE subscriptions, and background jobs that take a
  client-supplied id and run later with service privileges.
- **State/workflow authz**: action allowed in the wrong state (approve own request, edit after lock, reuse a
  one-time invite or signed link for another user).

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`. This class is a **missing check**, so the
work list is the list of routes, not a list of sinks.

1. **List every route.** With recon: `jq -r '.entry_points[] | [.method,.path,.file,.line,.auth_required] | @tsv' <run_dir>/codebase-map.json`.
   Without it: `G '@[A-Za-z_.]*(route|get|post|put|patch|delete)\(|router\.(get|post|put|patch|delete|use)\(|@(Get|Post|Put|Patch|Delete|Request)Mapping|Route::(get|post|put|patch|delete)|resources? :' .`
   Record one row per route: method, path, handler `file:line`.
2. **Record each route's gate.** Read the 5 lines above the handler and the router or blueprint setup.
   `G 'login_required|requires?_(role|admin|auth|permission)|admin_required|permission_classes|Depends\(|@PreAuthorize|@Secured|\[Authorize|AllowAnonymous|before_action|authorize\(|UseGuards|isAuthenticated|ensureLoggedIn|permitAll' .`
   Write for each route: `none`, `login`, or `role:<name>`. Open the gate function once and confirm it really
   rejects (returns 401/403 or raises), and write its `file:line`.
3. **Missing function-level check.** Group routes by file and by path prefix (`/admin`, `/internal`, `/api/v1`).
   In each group, name the gate most routes have. A route in the group without that gate that changes data
   or sits under an admin prefix goes to the decision table (row 1).
4. **Missing object-level check (IDOR).** For each handler that takes an id from the path, query or body, find the
   line that loads the object:
   `G '(get|find|filter|query|select|load|fetch)[A-Za-z_]*\(.*(id|Id|pk|uuid|key)|WHERE +[a-z_.]*id *= *' .`
   Then answer: is the caller (`current_user`, `g.user`, `req.user`, `request.user`, session user id, tenant id)
   inside the query, or compared with the loaded object before it is used? Write `yes file:line` or `no`.
5. **Sibling diff.** For each resource, make a table: one row per route on it (read, update, delete, export,
   download, share), one column "ownership check file:line". A `no` next to a `yes` goes to row 2.
6. **Mass assignment.**
   `G '\*\*(request|req|data|payload|body|json|kwargs)|\.update\((request|req)\.|Object\.assign\(|setattr\(|request\.all\(\)|params\.permit!|\.items\(\)|\.fill\(|merge\((req|request)\.' .`
   For each hit: is there an allowlist of field names before the write? Can `role`, `is_admin`, `owner_id`,
   `tenant_id`, `verified`, `plan`, `balance` pass? No allowlist goes to row 4.
7. **Client-trusted authorization.**
   `G '(request|req)\.(json|body|form|args|query|headers|cookies)[^\n]*(role|is_admin|admin|tenant|org_id|user_id)' .`
   A permission decision made from one of these values goes to row 5.
8. **Indirect and second-order access.** Check bulk routes (`ids[]`), exports, report builders, GraphQL
   resolvers, WebSocket handlers and background jobs that receive an id: the check must be on each id, at the
   time of use. Check child objects loaded by id after only the parent was checked.
9. **Gate and router disagree.** Only when a path-based gate exists (proxy rules, security matcher config):
   list the methods and path patterns the gate matches and the ones the router accepts. A method or path
   variant the router accepts and the gate does not match goes to row 6.
10. **Variants and ledger.** For every candidate, repeat steps 4 to 6 for the same model name and the same
    helper in all files, then write one `attempts.md` block per resource or route group, including clean ones.

## Finding or not (decision table)

Take the first row that matches.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | Route changes data or is under an admin prefix, its group's gate is absent, and no global gate (step 2) covers it | candidate, 80+ |
| 2 | Object loaded by client id, no caller in the query and no comparison before use, and a sibling route on the same resource has the check | candidate, 80+ |
| 3 | Same as row 2 but no sibling has a check either, and the object holds per-user or per-tenant data | candidate, 50 to 79 |
| 4 | Request body written to a model with no field allowlist, and the model has a privilege or ownership field | candidate, 80+ |
| 5 | A role, tenant or user id read from the request decides access | candidate, 80+ |
| 6 | The router accepts a method or path form that the gate does not match | candidate, 50 to 79 |
| 7 | The caller is in the query (`WHERE owner_id = ?`), in a base queryset or default scope, or compared before use | clean (name the line) |
| 8 | A central policy layer or global guard covers the route, and you read the rule that covers it | clean (name the rule) |
| 9 | The id comes from the session, not from the request | clean |
| 10 | The resource is public by design (read-only, no per-user data) | clean (say why) |
| 11 | The handler delegates to a service or layer you could not find or read | inconclusive: name the layer to read |
| 12 | Otherwise | inconclusive: say which of steps 2 to 5 could not be answered |

A check based only on `Referer`, a hidden form field, or a UI that hides the button is **not** a gate: treat it
as absent.

## Worked example

`app/invoices.py`:

```python
12  @bp.route("/invoices/<int:invoice_id>", methods=["GET"])
13  @login_required
14  def get_invoice(invoice_id):
15      row = db.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
16      if row is None:
17          abort(404)
18      return jsonify(dict(row))
19
20  @bp.route("/invoices/<int:invoice_id>", methods=["DELETE"])
21  @login_required
22  def delete_invoice(invoice_id):
23      row = db.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
24      if row is None or row["owner_id"] != g.user.id:
25          abort(404)
26      db.execute("DELETE FROM invoices WHERE id = ?", (invoice_id,))
27      return "", 204
```

A pattern matcher sees `@login_required` and a parameterized query and moves on. The procedure does not:

- Step 2: both routes have gate `login`. Step 4: `get_invoice` loads by `invoice_id` at line 15; `g.user` is
  not in the query and nothing compares `owner_id` before line 18: `no`. `delete_invoice`: `yes app/invoices.py:24`.
- Step 5: sibling table has `GET no`, `DELETE yes`. Decision table row 2: candidate, 80+.

The finding line appended to `findings.jsonl` (for a missing check, `file`/`line` is where the check belongs and
`sink` is what it fails to protect):

```json
{"id": "SH-ACCESS-CONTROL-001", "class": "access-control", "title": "GET /invoices/<id> returns any user's invoice (no ownership check)", "severity": "high", "cwe": ["CWE-639"], "owasp": ["A01:2021-Broken Access Control"], "file": "app/invoices.py", "line": 15, "source": "app/invoices.py:12 path parameter invoice_id, chosen by any logged-in user", "sink": "app/invoices.py:18 the invoice row is returned to the caller", "data_flow": [{"file": "app/invoices.py", "line": 12, "note": "invoice_id comes from the URL path; only @login_required guards the route"}, {"file": "app/invoices.py", "line": 15, "note": "row is loaded by id alone; g.user is not in the query"}, {"file": "app/invoices.py", "line": 18, "note": "row returned with no owner_id comparison; the DELETE sibling at line 24 has one"}], "why_it_matters": "Any logged-in user can read every other user's invoices by changing the id in the URL.", "payload": "GET /invoices/1001 with user B's session, where invoice 1001 belongs to user A", "mitigation": "Scope the query to the caller: SELECT * FROM invoices WHERE id = ? AND owner_id = ?, or compare row['owner_id'] with g.user.id before returning, as delete_invoice does.", "evidence": "app/invoices.py:15\n    row = db.execute(\"SELECT * FROM invoices WHERE id = ?\", (invoice_id,)).fetchone()\napp/invoices.py:24 (sibling with the check)\n    if row is None or row[\"owner_id\"] != g.user.id:\nNot checked: whether an API gateway in front of the app filters invoice ids.", "confidence": 85, "status": "candidate"}
```

Safe twin: if line 15 were `"SELECT * FROM invoices WHERE id = ? AND owner_id = ?", (invoice_id, g.user.id)`,
row 7 applies and the ledger block is:

```
## [access-control] app/invoices.py invoices routes - run-20260101-000000 #1
- technique: route list, gate per route, ownership check per handler, sibling diff (GET, DELETE)
- scope: app/invoices.py get_invoice, delete_invoice
- result: clean
- notes: owner scoped in the query at app/invoices.py:15 (owner_id = g.user.id) and compared at :24
```

## Severity for this class

| What the missing check exposes | Severity |
|---|---|
| Any caller, no login, reaches admin actions or all users' data | critical |
| A logged-in user reads or writes another tenant's data, or makes themselves admin (role, is_admin) | high |
| A logged-in user reads or changes another user's private data | high |
| A logged-in user reaches a function meant for a higher role, limited effect | high |
| Another user's low-sensitivity data (display name, public profile fields) | medium |
| Only the caller's own data, or data that is public anyway | low or not a finding |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sources & the key question
Every request carrying a **resource identifier** the client controls (path/query/body id, filename, key)
or a **capability** (action, role, flag). For each entry point in `codebase-map.json`, ask:
1. Is authentication required? (recon flags `auth_required`.)
2. After auth, is there an **ownership/tenant check** tying the resource to the caller?
3. Is there a **role/permission check** for the action?

## Sinks / patterns (grep targets)
- Handlers that fetch by client id without a scope: `findById(req.params.id)`, `Model.objects.get(pk=id)`,
  `repository.findOne(id)`, `SELECT ... WHERE id = <id>` with no `AND owner_id = <current_user>`.
- Missing decorators/middleware: routes lacking `@login_required`/`@requires_role`/`authorize()`/
  `[Authorize]`/`before_action`; Express routes without an auth middleware in the chain.
- Client-trusted authz: role/tenant taken from request body/JWT claim that the client can set, or from a
  hidden form field; `if (req.body.role === 'admin')`.
- Mass assignment: `User(**req.body)`, `user.update(req.body)`, `Object.assign(user, req.body)`,
  `Model.objects.update(**data)` letting `role`/`is_admin`/`tenant_id` through.
- Client-side-only gating: an action guarded only by hiding a UI button.
- **Guard APIs by stack - the absence is the bug**:
  - Django/DRF: view without `permission_classes`/`LoginRequiredMixin`; `ViewSet` with `queryset = X.objects.all()`
    and no `get_queryset` filter; custom `get_object` that skips `check_object_permissions`; `AllowAny`.
  - FastAPI/Flask: route missing `Depends(get_current_user)` / `@login_required`; dependency that authenticates but
    never compares `obj.owner_id` to the user. Router-level dependencies skipped by a sibling `APIRouter`.
  - Express/Nest/Next: `router.use(auth)` placed after the route it should cover; Nest controller without
    `@UseGuards` and no global guard; Next.js middleware `matcher` gaps, API routes and **server actions** that
    assume middleware already ran; auth enforced only in a React layout, not in the data fetch.
  - Spring: `permitAll()`/`anyRequest().permitAll()`, `antMatchers`/`requestMatchers` order (first match wins),
    `@PreAuthorize` present but `@EnableMethodSecurity`/`@EnableGlobalMethodSecurity` missing, `@PostAuthorize` on
    a mutating method (runs after the side effect), `findById` in `@RestController` with no principal.
  - Laravel/Rails: controller action without `$this->authorize`/`Gate::authorize`/policy middleware; `$guarded = []`,
    `Model::unguard()`, `$request->all()` into `create/update`; Rails `params.permit!`, `Model.find(params[:id])`
    instead of `current_user.models.find`, Pundit without `verify_authorized`/`policy_scope`.
  - ASP.NET: controller without `[Authorize]` and no `FallbackPolicy`; `[AllowAnonymous]` on a class; model binding
    of the entity itself (over-posting) instead of a DTO, `TryUpdateModelAsync` without an include list.
  - Go: handler registered on the mux without the auth middleware wrapper; `chi`/`gin` group created before
    `Use(auth)` is called.

## Variant hunting
Once one IDOR/missing check is found: grep the same data-access helper or model name across all handlers; list
every route sharing the same URL prefix, controller, or mixin; check the GraphQL/gRPC/mobile-API twin of the REST
route; check `export`, `download`, `preview`, `thumbnail`, `share`, `duplicate`, `restore`, `history`/`audit`
endpoints for the same object; check every field of a mass-assignment DTO, not just the one found (`role`,
`tenant_id`, `owner_id`, `verified`, `plan`, `balance`); look for the same id used in a signed URL or cache key.

## PoC templates
- IDOR: authenticate as user A, capture `GET /api/orders/1001`; replay as user B (or unauth) -> if B sees
  A's order, confirmed. Enumerate/increment/UUID-swap the id.
- BFLA: as a normal user, call the admin/mutating endpoint directly (`curl -X POST /admin/users -H
  'Authorization: <user-token>'`) -> success = missing function-level check.
- Priv-esc via mass assignment: `PATCH /api/me {"is_admin":true}` or `{"role":"admin"}` -> re-fetch profile.
- Tenant bypass: as tenant T1, request a resource id owned by T2.
- Verb tampering: retry a gated `POST`/`DELETE` action as `GET`/`PUT`/`HEAD` on the same path.
- Header override: send `X-Original-URL: /admin/deleteUser` (or `X-Rewrite-URL`) at a permitted path and see
  if the app routes to the restricted one.
- Path normalization: retry a blocked path with case changes, a trailing slash, or an appended extension
  (`/admin/deleteUser.json`) to see if the gate and the router disagree.
- Multi-step skip: as a low-privilege user, submit the request for a flow's *last* step directly, without
  performing the earlier steps that carried the authz check.

## False-positive filters
- Ownership/tenant enforced in a **query scope** (`WHERE owner_id = :me`), a base queryset
  (`get_queryset` filtered by user), row-level security, or shared middleware you must read to see.
- Central authorization layer (policy objects, Pundit/CanCan, Spring Security matchers, a gateway) applied
  before the handler - confirm the resource is actually covered by it, and that the gate's path/method
  matching is as permissive as the router's (same case/trailing-slash/suffix handling, all methods covered).
- The identifier is not attacker-controlled (server-derived from session).
- The "missing" check lives in a layer you have not read (gateway, base controller, global guard, DB row-level
  security, ORM default scope). Read it before reporting; cite the route it does or does not cover.
- Lookups by unguessable ids are still IDOR if the id is exposed elsewhere (lists, logs, shared links); only
  downgrade severity, do not dismiss, unless the id is truly secret and unlisted.
- Real evidence of a finding: a concrete path from request id to data access with no principal comparison, plus
  a second identity (user B / other tenant / lower role) that can reach it.
- Resource is intentionally public (read-only, non-sensitive) - confirm via intent, don't assume.
- Not a filter - flag it: an access check based only on the `Referer` header (fully attacker-controlled) is
  not a real control, even though it looks like a check is present.

## Detection signals (for defenders)
- **Logs needed**: web/API gateway or proxy access logs (user/session id, method, path, status, bytes, source IP),
  application audit log with actor id and object id, DB audit or query log, cloud audit logs for admin APIs.
- **IDOR / enumeration**: one principal requesting many distinct object ids in the same route template in a short
  window (sequential or high-cardinality ids), especially with a mix of 200 and 403/404; object owner id in the
  response or audit record differing from the actor id; a user touching objects of several tenants.
- **BFLA / priv-esc**: a low-role principal getting 2xx on admin route templates; first-ever use of an admin route
  by an account; role/permission field changes in audit logs not preceded by an admin action; PATCH to a profile
  route whose body carries privileged field names.
- **Gate bypass**: requests with unusual method on a gated path, case/trailing-slash/suffix variants of admin
  paths, or `X-Original-URL`/`X-Rewrite-URL` headers reaching the app.
- **Behaviour detection ideas**: (1) per-actor count of distinct object ids per route template per 10 minutes
  above a baseline, joined to objects whose owner is not the actor; (2) admin-route 2xx where the session role
  is not in the admin set.
- **ATT&CK**: T1190 (Exploit Public-Facing Application) for unauthenticated or remote abuse; T1078 (Valid Accounts)
  when a legitimate low-privilege account is used; T1213 (Data from Information Repositories) for bulk object reads.

## CWE / OWASP / severity
- CWE-639 (IDOR), CWE-862 (missing authz), CWE-863 (incorrect authz), CWE-284/285, CWE-566 (mass-assign).
  OWASP **A01:2021-Broken Access Control**.
- Severity: **high**->**critical** by data sensitivity and whether it's cross-tenant / privilege-gaining.

## Chaining hints
- IDOR read -> harvest other users' data/tokens -> `auth` account takeover.
- Mass-assignment priv-esc -> reach admin-only features -> which may enable RCE / config change.
- Combine with `secrets`/`sqli` reads for a full data-exfil chain. Often the escalation *step* in chains.

## Mitigation
Enforce authorization server-side at the object level on every access: scope queries by the authenticated
principal/tenant, use a central policy layer (deny by default), never trust client-supplied role/tenant,
and allowlist mass-assignable fields. Make sure the authz gate and the router agree on path matching
(method, case, trailing slash, suffix) and reject non-standard override headers (`X-Original-URL`); re-check
authorization on every step of a multi-step flow, not just the first; never rely on `Referer` as a control.
