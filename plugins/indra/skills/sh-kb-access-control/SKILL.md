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

## Detection signals to treat as strong evidence
- Handler reads an id from the request and passes it straight to a data-access call; no principal in the call.
- Two sibling handlers on one resource, one with a check and one without (copy-paste drift).
- Authz decision uses a value from the request body, a cookie other than the session, or an unverified JWT claim.
- Authz written in a `list` endpoint filter but not in `detail`, `update`, `export`, `download`, or `share`.

## Detection recipe
1. From `codebase-map.json`, list every entry point and its `auth_required`.
2. For each resource-fetching handler, `graft ask "does this handler check that the resource belongs to
   the current user"` (or read it) - look for a comparison against the authenticated principal.
3. Diff sibling endpoints: if `GET /doc/{id}` checks ownership but `DELETE /doc/{id}` doesn't, flag it. Also
   diff the methods/paths the **authz gate** matches against what the **router/handler** actually accepts
   (other verbs, case variants, trailing slash, suffix, `X-Original-URL`/`X-Rewrite-URL` handling).
4. Grep role checks and find endpoints that mutate/admin without one:
   `graft grep "is_admin|role\s*==|hasRole|requires_role|@Authorize|before_action|current_user" --json`.
5. For mass assignment, grep object-hydration-from-request patterns above and check for allowlists.
6. Enumerate mutating verbs per route (`rg "(post|put|patch|delete)\("` or framework route dump such as
   `rails routes`, `php artisan route:list`, Spring `@RequestMapping` scan) and confirm each has a gate.
7. Check non-HTTP entry points that reach the same data: GraphQL resolvers, gRPC methods, queue consumers,
   cron/admin scripts, WebSocket handlers, internal APIs trusted by network position only.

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
