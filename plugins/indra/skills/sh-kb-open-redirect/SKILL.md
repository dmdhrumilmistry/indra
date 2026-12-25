---
name: sh-kb-open-redirect
description: "Knowledge base for finding open/unvalidated redirects - user-controlled redirect targets that send victims to attacker sites, enabling phishing, token leakage, and OAuth/SSO abuse. Use when hunting open redirects. CWE-601, OWASP A01:2021-Broken Access Control."
---

# Open Redirect - Hunter Knowledge Base

The app redirects to a URL taken from user input without restricting the destination. On its own it's a
phishing/trust-abuse issue; chained (OAuth `redirect_uri`, token in URL, SSO), it can leak credentials or
tokens.

## When to hunt this
Login/logout `?next=`/`?return_to=`/`?redirect=`/`?url=` params, post-action redirects, OAuth/OIDC
`redirect_uri`, SSO relay-state, "continue to" links, URL shorteners/proxies, `Location` set from input.

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`.

1. **Find every redirect.**
   `G 'redirect\(|redirect_to|sendRedirect|HttpResponseRedirect|RedirectResponse|RedirectView|res\.redirect|\.redirect\(|header\(["'\'']Location|Location["'\''] *[:,]|setHeader\(["'\'']Location|http\.Redirect|Redirect\(|LocalRedirect|window\.location|location\.(href|assign|replace)|router\.(push|replace)|http-equiv=["'\'']refresh' .`
   One work-list row per hit: `file:line`, the target expression.
2. **Classify the target** from the line: `constant` (a literal or a named route), `built from server data`,
   or `variable`. Only `variable` rows continue.
3. **Trace the variable backwards** to its origin: query (`next`, `url`, `return`, `returnTo`, `redirect`,
   `redirect_uri`, `continue`, `dest`, `goto`, `callback`, `RelayState`, `state`), form or JSON body, cookie,
   `Referer` or `Host` header, session, or database. Write each hop as `file:line: what happens`.
4. **Find the check between origin and redirect** and copy it. Write what kind it is: none / prefix or
   substring test (`startswith`, `endswith`, `in`, `contains`, `indexOf`) / regex / parsed host compared to an
   allowlist / framework helper (`url_has_allowed_host_and_scheme`, `LocalRedirect`, `Url.IsLocalUrl`).
5. **Test the check by hand** with these strings and write pass or fail for each:
   `//evil.example`, `/\evil.example`, `https://evil.example`, `https://good.example.evil.example`,
   `https://evil.example/good.example`, `https://good.example@evil.example`, `javascript:alert(1)`.
   The check holds only if all are rejected (or cannot reach it).
6. **Second-order targets.** Where the target comes from the session, a cookie or the database, find the
   handler that stored it and repeat steps 3 to 5 from there.
7. **OAuth, OIDC and SAML.** If the app is an authorization server or identity provider, read how
   `redirect_uri`, `post_logout_redirect_uri` and `RelayState` are compared with the registered value: exact
   match, or prefix, substring, wildcard or regex.
8. **Siblings.** List the routes that redirect after an action: login, logout, register, password reset,
   OAuth callback, language or theme switch, error pages. Each one needs a row.
9. **Variants and ledger.** For each candidate, grep the same parameter name and the same validator helper in
   all files. Write one `attempts.md` block per route, including clean ones.

## Finding or not (decision table)

Take the first row that matches.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | Target is `variable` from a request value, and there is no check | candidate, 80+ |
| 2 | The check is a prefix or substring test or an unanchored regex, and at least one string of step 5 passes | candidate, 80+ |
| 3 | OAuth or SAML redirect target compared by prefix, substring, wildcard or regex | candidate, 80+ (high severity: codes or tokens leak) |
| 4 | Target comes from a stored value whose storing handler has no check | candidate, 50 to 79 |
| 5 | Client-side redirect (`location`, `router.push`) from a URL parameter with no check | candidate, 50 to 79 (when `javascript:` passes, write a ledger note for `xss`; do not file a second finding) |
| 6 | Target is a constant, a named route, or built only from server data | clean |
| 7 | Parsed host compared with an exact allowlist, scheme fixed, and all step 5 strings rejected | clean (name the line) |
| 8 | A framework helper that only allows local or allowlisted URLs guards it | clean (name the helper and line) |
| 9 | Only a path is taken from the request and it is appended to a fixed origin, with `//` and backslash rejected | clean (name the line) |
| 10 | The check calls a helper you could not find | inconclusive: name the helper |
| 11 | Otherwise | inconclusive: say which step 5 string you could not decide |

## Worked example

`app/login.py` and `app/urls.py`:

```python
# app/login.py
13  @bp.route("/login", methods=["POST"])
14  def login():
15      target = request.args.get("next", "/")
16      if not target.startswith("/"):
17          target = "/"
18      if check_password(request.form["user"], request.form["password"]):
19          return redirect(target)
20      return render_template("login.html"), 401

# app/urls.py
 5  def safe_next(target: str) -> str:
 6      if not target.startswith("/") or target.startswith("//") or "\\" in target:
 7          return "/"
 8      return target
```

`login()` has a check, so a reader who only asks "is there validation?" marks it safe. Step 5 decides:

- `login.py:16`, check kind: prefix test. `//evil.example` starts with `/`: passes. `/\evil.example`: passes.
  Row 2: candidate, 80+.
- `safe_next` in `urls.py`: `//evil.example` rejected (line 6), `/\evil.example` rejected (backslash),
  absolute URLs rejected (no leading `/`). Routes that use it are row 9: clean.

```json
{"id": "SH-OPEN-REDIRECT-001", "class": "open-redirect", "title": "Login redirects to the next parameter after a startswith('/') check that accepts //host", "severity": "medium", "cwe": ["CWE-601"], "owasp": ["A01:2021-Broken Access Control"], "file": "app/login.py", "line": 19, "source": "app/login.py:15 query parameter next of /login", "sink": "app/login.py:19 redirect(target)", "data_flow": [{"file": "app/login.py", "line": 15, "note": "target = request.args.get('next', '/'): attacker-controlled"}, {"file": "app/login.py", "line": 16, "note": "only check is target.startswith('/'), which //evil.example and /\\evil.example pass"}, {"file": "app/login.py", "line": 19, "note": "redirect(target) after a successful login"}], "why_it_matters": "A link to the real login page can send the user to an attacker's site right after they log in, which makes phishing pages convincing.", "payload": "/login?next=//evil.example/account", "mitigation": "Use the same check as safe_next() in app/urls.py: accept only a path that starts with one '/', is not followed by '/' or a backslash, and has no scheme or host after parsing.", "evidence": "app/login.py:16\n    if not target.startswith(\"/\"):\napp/login.py:19\n    return redirect(target)\nNot checked: whether next is also read from a cookie on the OAuth callback route.", "confidence": 85, "status": "candidate"}
```

```
## [open-redirect] app/urls.py safe_next and its callers - run-20260101-000000 #2
- technique: copied the validator and tested the seven step-5 strings by hand
- scope: app/urls.py safe_next; callers app/logout.py:9, app/prefs.py:22
- result: clean
- notes: rejects //, backslash and anything not starting with a single / at app/urls.py:6
```

## Severity for this class

| What the redirect enables | Severity |
|---|---|
| OAuth codes or tokens, SAML responses, or session tokens sent to an attacker's host | high |
| Bypass of an SSRF or `redirect_uri` allowlist that trusts this host (state it as a chain) | high |
| Redirect after login or from a trusted link, used for phishing | medium |
| Redirect that needs an unusual user action or only works to the same site | low |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sinks (grep targets)
- **Python**: `redirect(request.args.get(...))`, Flask `redirect(url)`, Django `HttpResponseRedirect(user)`,
  `return redirect(next)`.
- **JS/TS**: `res.redirect(userUrl)`, `window.location = user`, `location.href = user`, `location.assign`,
  Next.js `redirect(user)`.
- **Java**: `response.sendRedirect(user)`, Spring `"redirect:" + user`, `RedirectView`.
- **PHP**: `header("Location: " . $user)`. **Go**: `http.Redirect(w, r, userURL, ...)`.
- **C#/ASP.NET**: `Redirect(returnUrl)` without `Url.IsLocalUrl`/`LocalRedirect`, `Response.Redirect(user)`.
  **Rails**: `redirect_to params[:url]`, `redirect_back` with a `Referer`-derived target; Rails 7 can raise on
  external hosts (`raise_on_open_redirects`, default with `load_defaults 7.0`) unless `allow_other_host: true`.
  **Laravel**: `redirect($request->input('next'))`, `redirect()->away($user)`, `Redirect::to($user)`.
  **FastAPI/Starlette**: `RedirectResponse(url=user)`. **Nest**: `@Redirect()` with a returned `{url: user}`.
- **PHP without `exit`/`die`**: `header("Location: ...")` followed by more code keeps executing the handler after
  the redirect is sent (the redirect itself is not the only bug; check what runs next). **Server-side forwards**:
  Java `getRequestDispatcher(user).forward()`, Spring `"forward:" + user`: the target is not re-authorized, so a
  user-controlled forward can reach admin or internal handlers (see `access-control`).
- **Non-header redirects**: `<meta http-equiv="refresh" content="0;url=USER">`, `Refresh:` header, client-side
  `router.push(user)`/`navigate(user)`, `window.open(user)`, `document.location`, `<a href={user}>` on a "continue"
  page, `target` fields in JSON that the front end follows, JS reading `URLSearchParams`/`location.hash` then
  assigning to `location`.
- **Set headers by other means**: `Location` or `Refresh` headers built from `Host`/`X-Forwarded-Host`/`Referer`
  (redirect-to-self that trusts the Host header), framework "append slash" or "force HTTPS" redirects that echo a
  request-supplied host, reverse-proxy rewrite rules (`return 302 $arg_url`, `RewriteRule ... %{QUERY_STRING}`).
- Grep: `sendRedirect|res.redirect|HttpResponseRedirect|\bredirect\(|Location:\s|location.href|window.location`.
  Add: `redirect_to|RedirectResponse|redirect\(\)->away|IsLocalUrl|http-equiv|router\.(push|replace)|returnUrl|
  return_to|RelayState|continue=|callback=|dest(ination)?=|go=|goto=`.

## Variant hunting
Once one redirect is found: grep every other call to the same helper (`safe_redirect`, `redirect_back`, `get_next`,
`return_to` utilities) and every other parameter name in the app that carries a URL; check sibling flows (login,
logout, signup, password reset, email confirm, SSO callback, language/theme switcher, link shorteners, click
trackers, payment return, error pages) and API-versus-web twins; check copy-pasted validators for the weaker
copy; check every `Location`-building proxy/CDN rule. Also check whether a found redirect is usable as an `ssrf`
bypass or OAuth `redirect_uri` hop, which raises its severity.

## Payloads / PoC
- `?next=https://evil.com`, `?url=//evil.com` (scheme-relative), `?url=https:evil.com`,
  `?next=/\evil.com`, `?url=https://mysite.com.evil.com`, `?url=https://mysite.com@evil.com`,
  backslash/whitespace/CRLF tricks, `?url=javascript:alert(1)` (if it reaches a DOM sink).
- Bypass of `startswith("/")`: `//evil.com`, `/\evil.com`, `/%2f%2fevil.com`.
- PoC: request the endpoint with the crafted target and observe a redirect to the attacker host.

## False-positive filters
- Target is forced relative (leading single `/` **and** not `//`/`/\`) after normalization, or resolved
  against the app origin and re-checked.
- Destination validated against a strict host allowlist (exact host match, not substring/`endsWith`).
- An external allowlist is only sound when it compares parsed components (scheme, canonical host, effective
  port, constrained path), rejects userinfo (`https://good.com@evil.com`), and redirects to the exact validated URL,
  not a re-built or further-decoded one. Prefix/suffix/substring matches are a finding.
- Redirect target is server-chosen (not user input) or an opaque id mapped to a known URL.
- Framework guard in place and not bypassed: Django `url_has_allowed_host_and_scheme` (formerly
  `is_safe_url`) with `allowed_hosts` set, Rails 7 default `raise_on_open_redirects`, ASP.NET `LocalRedirect` /
  `Url.IsLocalUrl`, Spring `RedirectView` with `setHosts`/relative-only handling. Confirm it is called on the exact
  value used, after any decoding.
- Redirect is only to a path on the same origin, fixed prefix, and the user value goes after the prefix as a
  single path segment or a query parameter (not a host, not a path that can start with `/` or `\`).
- Real evidence of a finding: user-controlled input reaches a navigation or `Location` and you can show the
  concrete string that the validator (if any) accepts and the browser follows to another origin. A same-site
  redirect, or one that needs a post-auth session the attacker cannot arrange, is lower severity. Report
  severity by what the redirect enables (token/code leak, phishing from a trusted host), not by its existence.

## Detection signals (for defenders)
- **Logs needed**: web/proxy/WAF access logs with full query string, response status, and `Location` response header
  (or a gateway that records it); IdP/SSO logs for `redirect_uri` and `state` values and rejected-URI errors;
  email gateway logs for links to the app with embedded external URLs; browser/proxy referrer logs.
- **Attempts and abuse**: 301/302/303/307/308 responses whose `Location` host is not in the organization's
  domains, on routes that normally redirect internally; request parameters named `next`, `url`, `redirect`,
  `return_to`, `continue`, `RelayState` containing an absolute URL, a leading `//`, `/\`, encoded slashes, or
  `@`; one app URL appearing in many external messages (phishing campaign) with differing target values;
  OAuth authorization requests with unregistered or unusual `redirect_uri` values and mismatch errors.
- **Success in the OAuth chain**: an authorization code or token issued to a `redirect_uri` on an
  unexpected host, or a `Referer` of an external site carrying a code/token in the URL on its logs; the
  same code redeemed from a different client address than the one it was issued to.
- **Behaviour detection ideas**: (1) redirect responses from the app whose `Location` host is outside an allowlist
  of owned domains, grouped by route; (2) auth-code or token issuance followed by redemption from a different
  source IP or user agent within a short window.
- **ATT&CK**: T1566.002 (Phishing: Spearphishing Link) for the common abuse as a trusted-link launderer, T1190
  (Exploit Public-Facing Application) for abuse against the app, T1528 (Steal Application Access Token) when it
  leaks OAuth codes or tokens.

## CWE / OWASP / severity
CWE-601. OWASP A01:2021. Usually **medium** standalone; **high** when it leaks OAuth codes/tokens or is a
step in account takeover.

## Chaining hints
Open redirect + OAuth `redirect_uri` -> steal authorization code -> account takeover; + token/Referer leak
-> session theft (`auth`); + `ssrf` allowlist bypass (redirect from allowed host to internal); boosts
phishing credibility. Frequently the first hop in takeover chains.

## Mitigation
Avoid user-controlled redirect targets; if needed, allowlist exact destination hosts or force
same-origin/relative paths (reject `//`, `/\`, absolute URLs, and non-http schemes) after canonicalization;
for OAuth, exact-match `redirect_uri` against pre-registered values; show an interstitial for external links.
Prefer mapping a short id or token to a server-side destination over accepting URLs, and authorize every forward
target for the requesting user.
