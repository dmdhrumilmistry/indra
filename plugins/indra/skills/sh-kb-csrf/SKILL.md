---
name: sh-kb-csrf
description: "Knowledge base for finding Cross-Site Request Forgery - state-changing requests that rely only on ambient credentials (cookies) with no anti-CSRF token or SameSite protection. Use when hunting CSRF. CWE-352, OWASP A01:2021-Broken Access Control."
---

# Cross-Site Request Forgery (CSRF) - Hunter Knowledge Base

A logged-in victim's browser is tricked into sending a state-changing request; the app trusts the ambient
cookie and performs the action as the victim. Requires cookie-based auth and a missing anti-CSRF control.

## Preconditions to confirm first
1. The endpoint performs a **state change** (create/update/delete/transfer/settings).
2. Auth is via **ambient credentials** (session cookie / HTTP Basic), not a per-request header token that
   JS must attach (`Authorization: Bearer`) - pure Bearer-in-header APIs are generally not CSRF-able.
3. There is **no** effective anti-CSRF defense on that route.

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`.

1. **How does the browser prove who the user is?** Find it once:
   `G 'session|set_cookie|cookie|Authorization|Bearer|localStorage|sessionStorage' .`
   Write `cookie` (session cookie or cookie-carried token, sent automatically) or `header` (a token the
   front end adds to each request). If every state-changing route needs a `header` credential, log the class
   `clean` with that reason and stop.
2. **Global posture.** Is framework CSRF protection on for the whole app?
   `G 'CsrfViewMiddleware|csrf_exempt|CSRFProtect|csrf\.exempt|WTF_CSRF|csurf|lusca|csrf\(\)\.disable|ignoringRequestMatchers|VerifyCsrfToken|\$except|protect_from_forgery|skip_before_action *:verify_authenticity_token|ValidateAntiForgeryToken|IgnoreAntiforgeryToken|AutoValidateAntiforgeryToken' .`
   Write `on globally`, `off`, or `per route`, with the `file:line` that sets it.
3. **Exemptions.** List every exemption hit from step 2 with the route it covers.
4. **State-changing routes.** List routes that change state: every POST, PUT, PATCH, DELETE, and every GET whose
   handler writes (logout, delete, approve, unsubscribe, confirm, connect or link).
   `G 'methods=\[[^]]*(GET)[^]]*\]|\.get\(|@GetMapping|Route::get' .` then read each GET handler for a write.
5. **For each state-changing route, fill three cells:** token checked (yes with line, or no)? credential is
   `cookie`? what the action changes.
6. **Cookie flags and CORS.**
   `G 'SameSite|samesite|SESSION_COOKIE_SAMESITE|Access-Control-Allow-Origin|Access-Control-Allow-Credentials|supports_credentials|credentials *: *true|allowCredentials' .`
   Write the session cookie's SameSite value (`Strict`, `Lax`, `None`, or `not set`), and whether CORS reflects
   the request `Origin` together with credentials.
7. **How the token is checked.** Where a token check exists, read it: skipped when the token is missing
   (`if token and`)? only for POST? compared with a cookie value with no signature? method override
   (`_method`, `X-HTTP-Method-Override`) reaching the handler another way?
8. **Missing checks around it.** Login form (login CSRF), OAuth link and callback routes (is `state` checked?),
   WebSocket upgrade authenticated by cookie with no `Origin` check.
9. **Variants and ledger.** For each candidate, list every other exemption and every other route in the same
   file. Write one `attempts.md` block per route group, including clean ones.

## Finding or not (decision table)

Take the first row that matches. CSRF is ONE finding for the whole application: file the first
route that matches a candidate row, list up to five more routes in its `evidence` (each as
`path:line` plus the pasted route line), and give every other matching hit the outcome
`-> other class: <that id>`.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | Credential is `header` only (no cookie auth, no HTTP Basic) for this route | clean (say where the header is required) |
| 2 | Route changes state, credential is `cookie`, token check absent or exempted, SameSite is `None` or the route is a GET | candidate, 80+ |
| 3 | Route changes state, credential is `cookie`, token check absent or exempted, SameSite `Lax`, `Strict` or not set, method is not GET | candidate, 50 to 79 (say that the browser default may block it) |
| 4 | Token check exists but is skipped when the token is missing, is not tied to the session, or covers only some methods the handler accepts | candidate, 50 to 79 |
| 5 | CORS reflects any `Origin` and allows credentials | not filed by this class: outcome `-> other class: misconfig` and a ledger note `for misconfig: <file>:<line> ...` (file it here, 80+, only when `misconfig` is not in `scope.json` `classes`) |
| 6 | OAuth link or callback without a `state` check; cookie-authenticated WebSocket without an `Origin` check | candidate, 50 to 79 |
| 7 | The exempt route is a webhook or API authenticated by a signature or key in the request, not by cookie | clean (name the signature check) |
| 8 | Route requires a custom header or JSON content type that the server enforces, and CORS does not allow other origins | clean (name the enforcing line) |
| 9 | Framework protection is on globally and the route has no exemption | clean |
| 10 | The action has no effect worth forging (changes nothing, a display preference, logout) | clean; when the missing token is still worth fixing, write `- hardening: <one sentence> (<file>:<line>)` in the ledger block |
| 11 | Otherwise | inconclusive: say which cell of step 5 is empty |

## Worked example

`app/settings_views.py` (Django; `settings.py` enables `CsrfViewMiddleware` and sets
`SESSION_COOKIE_SAMESITE = "None"` at `settings.py:48` because the app is embedded in a partner site):

```python
14  @login_required
15  def update_profile(request):
16      form = ProfileForm(request.POST, instance=request.user)
17      if form.is_valid():
18          form.save()
19      return redirect("/settings")
20
21  @csrf_exempt
22  @login_required
23  def change_email(request):
24      if request.method == "POST":
25          request.user.email = request.POST["email"]
26          request.user.save()
27      return redirect("/settings")
```

- Step 1: session cookie, so `cookie`. Step 2: `on globally`. Step 3: one exemption, `change_email`, line 21.
- Step 5 for `change_email`: token checked `no` (exempt), credential `cookie`, changes the account email.
  Step 6: SameSite is `None` (`settings.py:48`). Row 2: candidate, 80+.
- `update_profile`: no exemption, global protection applies. Row 9: clean.

```json
{"id": "SH-CSRF-001", "class": "csrf", "title": "Email change endpoint is exempt from CSRF protection and uses a cookie session", "severity": "high", "cwe": ["CWE-352"], "owasp": ["A01:2021-Broken Access Control"], "file": "app/settings_views.py", "line": 21, "source": "A cross-site form post from any page the victim visits while logged in", "sink": "app/settings_views.py:25 the account email is replaced", "data_flow": [{"file": "app/settings_views.py", "line": 21, "note": "@csrf_exempt removes the framework token check for this view"}, {"file": "app/settings_views.py", "line": 22, "note": "@login_required: identity comes from the session cookie, sent automatically by the browser"}, {"file": "app/settings_views.py", "line": 25, "note": "request.POST['email'] saved as the account email; no current password asked"}], "why_it_matters": "A page the victim visits can change the email on their account, and the attacker then resets the password through that email.", "payload": "<form action=\"https://app.example/settings/email\" method=\"POST\"><input name=\"email\" value=\"attacker@example.net\"></form><script>document.forms[0].submit()</script>", "mitigation": "Remove @csrf_exempt so the middleware token check applies, and ask for the current password before changing the email.", "evidence": "app/settings_views.py:21\n@csrf_exempt\napp/settings_views.py:25\n    request.user.email = request.POST[\"email\"]\nsettings.py:48\nSESSION_COOKIE_SAMESITE = \"None\"\nNot checked: whether a proxy in front of the app adds an Origin check.", "confidence": 80, "status": "candidate"}
```

The ledger block for the safe sibling:

```
## [csrf] app/settings_views.py settings routes - run-20260101-000000 #1
- technique: global posture, exemption list, three-cell table per state-changing route
- scope: app/settings_views.py update_profile, change_email
- result: found: SH-CSRF-001
- notes: update_profile is clean: CsrfViewMiddleware applies and the view has no exemption
```

## Severity for this class

| What a forged request does | Severity |
|---|---|
| Changes email, password, MFA or recovery data; adds an API key or admin; moves money | high |
| Changes or deletes the user's data; links an attacker's external account | medium to high, by the data |
| Login CSRF, logout, low-value toggles | low to medium |
| Credentialed CORS that lets another origin read responses | high |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sinks / patterns (grep targets)
State-changing route handlers (`POST`/`PUT`/`PATCH`/`DELETE`, or `GET` that mutates) that:
- lack CSRF middleware/decorator, or explicitly disable it: `csrf_exempt`, `@csrf.exempt`,
  `skip_before_action :verify_authenticity_token`, `csrf: false`, Spring `.csrf().disable()`,
  Express without `csurf`, `SameSite=None`/absent on the session cookie.
- Grep: `csrf_exempt|verify_authenticity_token|csrf().disable|csurf|SameSite|@csrf`.
- **Framework posture, per stack** (what "on" looks like, and how it is switched off):
  - Django: `CsrfViewMiddleware` in `MIDDLEWARE`; `@csrf_exempt` on a view, `csrf_exempt(as_view())` in urls,
    DRF `SessionAuthentication` enforces CSRF but `TokenAuthentication` does not (so a view mixing cookie auth with
    exemption is exposed); `CSRF_COOKIE_SAMESITE`/`SESSION_COOKIE_SAMESITE` set to `None`.
  - Flask/FastAPI: no CSRF by default; `flask_wtf.CSRFProtect` missing or `@csrf.exempt`; FastAPI with cookie auth
    and no token/origin check is exposed.
  - Express/Nest/Next: `csurf` is deprecated, check for a maintained equivalent or custom double-submit; Next.js
    route handlers (`route.ts` POST) with cookie auth have no built-in CSRF check (server actions compare
    `Origin` to `Host` by default); Nest `app.use(csurf())` absent.
  - Spring: `http.csrf().disable()` / `csrf(AbstractHttpConfigurer::disable)` together with session-cookie login,
    `ignoringRequestMatchers`/`ignoringAntMatchers` covering state-changing routes. Disabling is fine for stateless
    Bearer APIs only.
  - Laravel: `VerifyCsrfToken::$except` entries; `api` routes using the `web` session guard. Rails:
    `protect_from_forgery with: :null_session` (unauthenticated on failure, still verify) or `:exception` missing,
    `skip_forgery_protection`. ASP.NET: missing `[ValidateAntiForgeryToken]`/`AutoValidateAntiforgeryToken`,
    `[IgnoreAntiforgeryToken]` on cookie-auth actions.

## Variant hunting
Once one exempt or unprotected route is found: list every other route in the same router/controller/blueprint that
inherits the exemption; grep every `csrf_exempt`/`skip_before_action`/`ignoring*`/`except` entry and re-check what
each really protects; check API versions, mobile/legacy routes, admin panels, and webhook-style endpoints that
were exempted for third-party callers but also accept browser sessions; check sibling mutations on the same
resource (profile edit exempt means email change may be too) and the GET twin of each POST.

## Payloads / PoC
- Auto-submitting form: an HTML page with `<form action="https://target/settings" method="POST">` and
  hidden inputs, plus `<script>document.forms[0].submit()</script>`; victim visiting it triggers the action.
- For JSON endpoints that accept `text/plain` or don't check content-type: a form with
  `enctype="text/plain"` crafting a JSON-ish body.
- GET-based state change: `<img src="https://target/delete?id=5">`.
- PoC = the victim, while logged in, loads the attacker page and the state change occurs.

## False-positive filters
- Anti-CSRF token required and validated (synchronizer token, double-submit cookie) on the route.
- `SameSite=Lax` (default in modern browsers) or `Strict` on the session cookie - mitigates most CSRF;
  note residual risk for top-level GET navigations under Lax.
- Auth is a header token the browser won't auto-attach cross-site (Bearer), not a cookie.
- Endpoint requires a custom header (forces CORS preflight) and CORS is not permissive.
- A legitimately exempt route: signed webhook receivers (HMAC verified), Bearer/API-key-only APIs, endpoints that
  take no cookie auth. Confirm the handler really ignores session cookies before dismissing the exemption.
- `SameSite=Lax` is not a full defense: same-site attackers (sibling subdomain, XSS elsewhere on the site), `GET`
  mutations via top-level navigation, and the brief Lax+POST allowance Chrome gives cookies with no explicit
  `SameSite` still apply. Report with reduced severity, and say which condition is needed.
- Naive double-submit (token in a cookie compared only with a copy of itself, no session binding or HMAC) is
  weak: an attacker who can write cookies on the domain (sibling subdomain, subdomain takeover) sets both values.
  Prefer a signed double-submit bound to the session ID, with a `__Host-` cookie prefix. Report reduced severity
  and name the cookie-write condition.
- An `Origin`/`Referer` check is only real if it matches the whole origin (not a prefix or suffix such as
  `example.org.attacker.com`) and never allowlists the literal `null` origin (sandboxed iframes produce it).
  A `Sec-Fetch-Site: cross-site` reject on non-safe methods is a valid control only with an Origin/Referer
  fallback for browsers that omit `Sec-Fetch-*`, and only if proxies do not strip the headers.
- Client-side CSRF: same-origin JS that builds a request from a URL fragment, `window.name` or `postMessage`
  data bypasses token and SameSite defenses because the request is genuinely same-origin. Grep for `fetch(` or
  `XMLHttpRequest` built from `location.hash`/`location.search`/`event.data`.
- Real evidence of a finding: cookie-authenticated state change, no validated token or `Origin`/`Referer` check
  (or one with a bypass), a cookie policy that sends it cross-site, and no preflight requirement. Impact must be
  stated (what the forged request changes).

## Detection signals (for defenders)
- **Logs needed**: web/proxy/WAF access logs with method, path, status, `Origin`, `Referer`, `Sec-Fetch-Site`,
  `Content-Type`, session or user id; application audit log for the resulting state change.
- **Exploitation shape**: state-changing requests (POST/PUT/DELETE, or mutating GET) carrying a cookie session
  where `Origin`/`Referer` is absent or a foreign site, or `Sec-Fetch-Site: cross-site`; requests with a
  `text/plain` or form content type to a JSON-only route; a settings/email/password change with no preceding
  page load of the settings view in the same session.
- **Impact signals**: email, password, MFA, API key, webhook, or payout-destination changes shortly after a
  session arrives from an external referrer; the same victim-side action fanning out across many accounts with
  an identical foreign `Referer`.
- **Behaviour detection ideas**: (1) sensitive account-change routes where `Origin`/`Referer` host is not an
  allowed host (or `Sec-Fetch-Site` is `cross-site`) and the response is 2xx; (2) many distinct users hitting the
  same mutation with the same external referrer host in a short window.
- **ATT&CK**: no single technique maps cleanly; T1190 (Exploit Public-Facing Application) fits the abuse of the
  app, and T1098 (Account Manipulation) fits the common outcome of changed credentials, email, or keys.

## CWE / OWASP / severity
CWE-352. OWASP A01:2021. Severity by action impact: account/email/password change or money transfer ->
**high**; low-value toggles -> medium/low.

## Chaining hints
CSRF + `xss` (steal token then forge) ; CSRF to change email/password -> account takeover; CSRF to add an
attacker OAuth/app -> persistence; often combined with `access-control` to hit privileged actions.

## Mitigation
Enable framework CSRF protection on all state-changing routes (don't blanket-exempt); require a
synchronizer or double-submit token; set session cookies `SameSite=Lax`/`Strict` + `Secure`; prefer
non-ambient auth for APIs; reject simple content types (`text/plain`, form, multipart) on JSON
routes; use signed (session-bound) double-submit, not the naive form; require a custom header for JSON APIs and lock down CORS.
