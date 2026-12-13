---
name: sh-kb-auth
description: "Knowledge base for finding authentication and session-management failures - weak login, broken JWT/session handling, password/reset flaws, MFA bypass, credential storage issues. Use when hunting authentication (not authorization - see sh-kb-access-control). CWE-287/384/613/620/640, OWASP A07:2021-Identification and Authentication Failures."
---

# Authentication & Session - Hunter Knowledge Base

Failures in proving *who* the user is (vs `access-control`, which is *what* they may do). Covers login,
sessions, tokens, password handling, and account recovery.

## What to hunt
- **JWT flaws**: `alg:none` accepted; algorithm confusion (RS256 verified with the public key as an HMAC
  secret); signature not verified (`decode` without verify); secret hardcoded/weak (offline-brute-forceable);
  no `exp` check; trusting unverified claims for authz. **Header-parameter injection**: `kid` used to look up
  the verification key via a path (traversal to a predictable low-entropy file, e.g. `/dev/null` -> empty-string
  HMAC key) or a DB query (SQLi); `jwk` header lets the server verify against an attacker-embedded public key
  (attacker signs with the matching private key); `jku`/`x5u` header points to an attacker-hosted key
  set/certificate with no host allowlist.
- **Session management**: session id not rotated after login (fixation, CWE-384); no server-side
  invalidation on logout; predictable/low-entropy tokens; missing `HttpOnly`/`Secure`/`SameSite`; overly
  long/absent expiry (CWE-613); session token in URL.
- **Password handling**: plaintext or fast-hash storage (`md5`/`sha1`/unsalted) instead of bcrypt/scrypt/
  argon2 (CWE-256/916); no rate limiting / lockout (credential stuffing, CWE-307); timing-unsafe comparison
  of secrets (`==` on tokens); lockout counter keyed by source IP instead of the account (trivially bypassed
  with distributed attempts) or a lockout with no path to self-recovery (usable as a DoS against a victim).
- **Account recovery**: guessable/predictable reset tokens, reset token that doesn't expire or isn't
  single-use, host-header poisoning in reset links, user enumeration via differing responses (CWE-640).
- **MFA**: verification step skippable, OTP not rate-limited/reusable, backup-code weaknesses.
- **Broken "remember me"** / trust tokens; OAuth `state` missing (CSRF on login); redirect_uri not validated.
- **OAuth/OIDC/SSO client side**: ID token accepted without checking `iss`, `aud`, `exp`, `nonce`; account linking
  or login by email claim without `email_verified`; matching users by email across providers (pre-account takeover);
  SAML assertion signature checked on the wrong element or not required; PKCE absent on public clients.
- **API keys / service tokens**: long-lived, not hashed at rest, not scoped, compared with `==`, accepted in query
  strings (end up in logs), or an "internal" header (`X-Forwarded-User`, `X-Internal`) trusted from the client.
- **Missing-check bugs (no sink to grep)**: a route or method never wrapped by the auth middleware; a second login
  path (mobile, legacy, `/api/v1`, SSO callback, magic link, impersonation/"login as") that skips MFA or lockout;
  password change or email change that does not require the current password or re-auth; reset flow that returns
  the token or a session in the response; sessions not revoked on password change/reset/MFA change.
- **Stored/second-order**: attacker-registered username or email that later collides with a privileged identity
  (case, Unicode normalization, trailing space, `+` alias); invite/verification tokens reused across accounts.

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`.

1. **Find every place an identity is established.** From `codebase-map.json` or by grep:
   `G 'login|signin|sign_in|authenticate|session\[|set_cookie|jwt\.|jsonwebtoken|verify_?token|decode\(|current_user|api[_-]?key|reset|forgot|magic|otp|mfa|totp|impersonat' .`
   Write one work-list row per flow: web login, API token check, API key check, SSO or OAuth callback, magic
   link, password reset request, password reset confirm, MFA step, logout, impersonation.
2. **Token verification (JWT and similar).** For each decode or verify call, read its arguments:
   `G 'jwt\.decode|jwt\.verify|verify_signature|algorithms?=|alg|none|decode\(.*verify|ignoreExpiration|parseUnsecuredClaims|parseClaimsJwt\(' .`
   Answer: signature verified (yes/no)? algorithm list fixed in code (yes/no)? expiry checked (yes/no)? key from
   config or secret store, not a literal (yes/no)? Any `no` goes to the decision table.
3. **Compare every login-like path with the main one.** For each row of step 1 that issues or accepts an
   identity, write: verifies credential or token (line), checks MFA (line), checks lockout or rate limit (line).
   A path that skips what the main path does goes to row 2.
4. **Password storage and comparison.**
   `G 'md5|sha1|sha256|hashlib|bcrypt|argon2|scrypt|pbkdf2|password_hash|check_password|== *password|password *==|strcmp|compare' .`
   Record the hash function used for passwords and how reset tokens, API keys and OTPs are compared.
5. **Reset and one-time tokens.** Read the reset request and confirm handlers. Record: how the token is made
   (which random source), its expiry, whether it is deleted or marked used on success, and where the link
   host comes from (`Host` or `X-Forwarded-Host` header = attacker-controlled).
6. **Session handling.** Is a new session id issued at login (`session.regenerate`, `session.clear()` then
   set, `rotate`, `cycle_key`)? Are `Secure`, `HttpOnly`, `SameSite` set? Does logout destroy the server-side
   session? Do password and email changes revoke other sessions and tokens?
7. **Missing checks.** For password change, email change, MFA disable and API-key creation: is the current
   password or a fresh login required? For login, reset, OTP: is there any attempt limit?
8. **Second-order identity.** Check that usernames and emails are normalized the same way at registration and
   at login (case, Unicode, trailing spaces), and that an unverified email cannot claim an existing account
   through SSO linking.
9. **Variants and ledger.** For each candidate, repeat step 2 or 3 for every other auth helper and middleware
   in the code base. Write one `attempts.md` block per flow, including clean ones.

## Finding or not (decision table)

Take the first row that matches.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | A token is decoded with signature verification off, with `alg` taken from the token, or with `none` accepted, and the result identifies the caller | candidate, 80+ |
| 2 | A login-like path issues or accepts an identity without the credential, MFA or lockout check the main path has | candidate, 80+ |
| 3 | The signing key or session secret is a literal in source or a config default that reaches production | not filed by this class: outcome `-> other class: secrets` and a ledger note `for secrets: <file>:<line> ...` (file it here, 80+, only when `secrets` is not in `scope.json` `classes`) |
| 4 | Passwords stored plain, or hashed with MD5, SHA-1 or unsalted SHA-256 | candidate, 80+ |
| 5 | Reset or OTP token from a non-cryptographic random source, with no expiry, or reusable after success | candidate, 50 to 79 (80+ when two of the three hold) |
| 6 | Reset link host built from a request header | candidate, 50 to 79 |
| 7 | No new session id at login, or logout leaves the server session valid | candidate, 50 to 79 |
| 8 | No attempt limit on login, reset or OTP anywhere in code or config you can read | candidate, under 50 (say that a gateway limit was not visible) |
| 9 | Password or email change without the current password, or without revoking other sessions | candidate, 50 to 79 |
| 10 | `jwt.decode` without verification used only to read a claim for logging or routing, and verification happens before any trust decision | clean (name the verifying line) |
| 11 | Missing cookie flag only, in a dev-only config file | clean (say which file) |
| 12 | The flow hands off to an identity provider or library you cannot read | inconclusive: name it |
| 13 | Otherwise | inconclusive: say which question of steps 2 to 7 has no answer |

## Worked example

`app/api_auth.py` (the API path) and `app/web_auth.py` (the web path):

```python
# app/api_auth.py
 6  def load_api_user():
 7      header = request.headers.get("Authorization", "")
 8      token = header.removeprefix("Bearer ")
 9      claims = jwt.decode(token, options={"verify_signature": False})
10      g.user_id = claims["sub"]

# app/web_auth.py
12  def load_web_user():
13      token = request.cookies.get("session_token", "")
14      claims = jwt.decode(token, SECRET, algorithms=["HS256"])
15      g.user_id = claims["sub"]
```

A reader who checks only the main login sees `web_auth.py` verifying and stops. Step 3 forces the comparison:

- Step 1 rows: web cookie check, API token check. Step 2 for `api_auth.py:9`: signature verified `no`.
  For `web_auth.py:14`: `yes`, algorithm fixed `yes`.
- Step 3: the API path accepts an identity without the check the web path has. Rows 1 and 2 match: 80+.

```json
{"id": "SH-AUTH-001", "class": "auth", "title": "API token decoded without signature verification: any caller can forge an identity", "severity": "critical", "cwe": ["CWE-347", "CWE-287"], "owasp": ["A07:2021-Identification and Authentication Failures"], "file": "app/api_auth.py", "line": 9, "source": "app/api_auth.py:8 Authorization header of any request to an /api route", "sink": "app/api_auth.py:10 g.user_id is set from the unverified token claim", "data_flow": [{"file": "app/api_auth.py", "line": 8, "note": "token read from the Authorization header, fully attacker-controlled"}, {"file": "app/api_auth.py", "line": 9, "note": "jwt.decode called with verify_signature False: the signature is not checked"}, {"file": "app/api_auth.py", "line": 10, "note": "claims['sub'] becomes g.user_id for the rest of the request"}], "why_it_matters": "Anyone can write a token with another user's id and act as that user on every API route.", "payload": "Authorization: Bearer <header>.<base64 of {\"sub\": 1}>.x  (signature part can be anything)", "mitigation": "Verify the token: jwt.decode(token, SECRET, algorithms=[\"HS256\"]) with no verify_signature override, as the web path at app/web_auth.py:14 does.", "evidence": "app/api_auth.py:9\n    claims = jwt.decode(token, options={\"verify_signature\": False})\napp/web_auth.py:14 (the web path verifies)\n    claims = jwt.decode(token, SECRET, algorithms=[\"HS256\"])\nNot checked: whether a gateway in front of /api validates tokens first.", "confidence": 90, "status": "candidate"}
```

Safe twin: if line 9 were `claims = jwt.decode(token, SECRET, algorithms=["HS256"])`, row 13 is not reached,
no row matches a defect, and the ledger block is:

```
## [auth] app/api_auth.py API token check - run-20260101-000000 #1
- technique: read every jwt.decode call; compared the API path with the web path (verify, alg, expiry, key)
- scope: app/api_auth.py load_api_user, app/web_auth.py load_web_user
- result: clean
- notes: signature verified with a fixed algorithm at app/api_auth.py:9; key from config, checked in step 2
```

## Severity for this class

| What the flaw gives | Severity |
|---|---|
| Log in as any user, or forge a token, with no credentials | critical |
| Take over one account with user interaction or a guessable or leaked value (reset poisoning, predictable token) | high |
| Offline cracking made easy (weak or unsalted password hash), missing lockout on login or OTP | high |
| Session fixation, sessions that survive logout or password change | medium |
| Missing `Secure` or `HttpOnly` on the session cookie in the production configuration | low |
| Username or email enumeration (a sign-up, login or reset message that says whether an account exists), no rate limit on a form with nothing else wrong | not a finding (a `- hardening:` ledger line) |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sinks / patterns (grep targets)
`jwt.decode(`/`verify(`, `algorithms=`, `verify=False`, `verify_signature`, `md5(`/`sha1(` near "password",
`==` comparing tokens/HMACs (vs `hmac.compare_digest`/`crypto.timingSafeEqual`), `session[`, `set_cookie`,
`SECRET_KEY`, `random`/`Math.random` for tokens, `password_reset`, `otp`, `login`, `authenticate`, JWT header
parsing that reads `kid`/`jwk`/`jku`/`x5u` before signature verification.

Guard APIs and their unsafe forms, by stack:
- **Python**: PyJWT `jwt.decode(t, options={"verify_signature": False})` or missing `algorithms=[...]`; Django
  `check_password` fine but `User.objects.filter(password=...)`, `MD5PasswordHasher`/`UnsaltedSHA1` in
  `PASSWORD_HASHERS`; Flask `session` with a weak/default `SECRET_KEY`; `itsdangerous` tokens without `max_age`.
- **JS/TS**: `jsonwebtoken` `jwt.decode()` used for authz (no verify), `verify` without `algorithms`, `ignoreExpiration:
  true`; `express-session` missing `regenerate()` on login, `cookie.secure` false; passport
  `done(null, user)` before checking the password; NextAuth `callbacks.signIn` returning true unconditionally.
- **Java/Spring**: `NoOpPasswordEncoder`, `Jwts.parser().parse(` (unsigned accepted) vs `parseClaimsJws`;
  `sessionFixation().none()`; `permitAll` on `/actuator/**`; `==` on `String` secrets.
- **Go**: `jwt.Parse` keyfunc that does not check `token.Method`; `bytes.Equal`/`==` on MACs vs `subtle.ConstantTimeCompare`.
- **PHP/Laravel**: `md5(`/`sha1(` for passwords, `==` loose comparison on tokens/hashes (type juggling, `0e...`
  strings), missing `session()->regenerate()` after login, `Auth::loginUsingId` fed from request data.
- **Ruby/Rails**: Devise `config.stretches` very low, `reset_password_within` very long, `secret_key_base` committed;
  `==` on tokens vs `ActiveSupport::SecurityUtils.secure_compare`.
- **C#/ASP.NET**: `ValidateIssuer/Audience/Lifetime/IssuerSigningKey = false`, `RequireSignedTokens = false`,
  `SignatureValidator` that returns the token unvalidated; cookie `ExpireTimeSpan` huge with `SlidingExpiration`.

## Variant hunting
Once one weak spot is found, grep the same helper across the code base: every caller of the unsafe `decode`, every
other place `==` compares a secret, every other token generator using the same RNG, every other cookie set without
the flags. Check sibling flows for the same flaw (password reset vs email-change vs invite vs magic link vs API-key
rotation), the same flaw in a second service or language that shares the token format, and old API versions or
mobile endpoints that kept the pre-fix logic.

## Payloads / PoC
- JWT none: set header `{"alg":"none"}`, drop signature, change `sub`/`role`. Confusion: sign with RS256
  public key as HMAC secret. Expired token still accepted -> no `exp` check.
- JWT header injection: `kid` -> `../../../../dev/null` (then sign with empty-string HMAC key) or a SQLi
  string if `kid` feeds a key-lookup query; `jwk` -> attacker's own public key embedded in the header, token
  signed with the matching private key; `jku`/`x5u` -> attacker-controlled URL serving a malicious key
  set/certificate.
- Fixation: set a session id pre-login, authenticate, check it's unchanged.
- Reset poisoning: `POST /forgot` with `Host: attacker.com` -> link points to attacker.
- Enumeration: compare responses/timing for known vs unknown usernames.

## False-positive filters
- Vetted library with defaults (Django auth, Devise, Spring Security, NextAuth, Passport) used correctly.
- JWT verified with the right algorithm+secret and `exp`/`nbf` enforced; secret from env/secret manager.
- `kid` resolves only against a fixed in-memory/config map of known key ids (no path/DB use); `jwk` header
  ignored in favor of a pinned server-side key; `jku`/`x5u` restricted to a strict host allowlist.
- Passwords via bcrypt/argon2/scrypt with per-user salt; constant-time compares for secrets.
- Session id from a CSPRNG; cookie flags set; rotation on login present in middleware.
- A "missing" lockout or MFA step that a gateway, WAF, or identity provider enforces upstream (confirm in config,
  not by assumption). `jwt.decode` without verify is fine only if the result never feeds an authz decision.
- Real evidence of a finding: the verify/compare/regenerate call is absent or misconfigured on a path an anonymous
  request can reach, and you can state what forged or replayed input is accepted. Missing flags or enumeration alone
  are low-to-medium; do not inflate.
- Lockout counter keyed by account (not just source IP) with a bounded exponential delay, and a working
  self-recovery path so lockout can't be used to lock out a victim.

## Detection signals (for defenders)
- **Logs needed**: identity provider / auth service logs (username, outcome, reason, source IP, user agent, MFA
  result), web/proxy logs for login/reset/token routes, app session logs, cloud audit logs for console/API sign-ins.
- **Credential attacks**: many failed logins across many usernames from one source or ASN, or many sources against
  one account; high failure rate followed by a success from the same source; success from a new device/geo right
  after a burst of failures; password-reset requests for many accounts; reset requests with a `Host` or
  `X-Forwarded-Host` that is not an allowed hostname.
- **Token forgery**: valid-looking sessions or JWTs with an `alg` of `none` or unexpected, `kid`/`jku`/`jwk` values
  that are paths or external URLs, tokens whose subject or role never appears in a prior login event, tokens used
  after expiry, one token used from many IPs.
- **Post-compromise**: password/email/MFA change followed by new sessions from a different source, MFA method added
  then immediate sensitive action, session created with no preceding authentication event.
- **Behaviour detection ideas**: (1) login events grouped by source IP with distinct-username count over a window,
  joined to later success; (2) authenticated requests whose session/token id has no matching login event in the
  auth log (forged or replayed token).
- **ATT&CK**: T1110 (Brute Force; sub-techniques .003 password spraying, .004 credential stuffing), T1078 (Valid
  Accounts), T1190 (Exploit Public-Facing Application) for auth-bypass flaws, T1550 (Use Alternate Authentication
  Material) for forged or stolen tokens, T1556 (Modify Authentication Process) for MFA/auth-flow tampering.

## CWE / OWASP / severity
CWE-287/384/613/620/640/307/916. OWASP A07:2021. Auth bypass / token forgery -> **critical**; weak hashing
or missing lockout -> high; missing cookie flags / enumeration -> medium.

## Chaining hints
Weak session/JWT + `xss` or `open-redirect`/Referer leak -> token theft -> takeover; user enumeration +
no lockout -> credential stuffing; reset-token flaw -> account takeover; `access-control` IDOR that leaks
tokens feeds this. Auth bypass unlocks every authenticated finding.

## Mitigation
Use a maintained auth framework; verify JWT signature+alg+exp (never `none`); pin/allowlist the verification
key rather than trusting `kid`/`jwk`/`jku`/`x5u` from the token itself; store passwords with argon2/bcrypt+salt;
constant-time secret comparison; rotate session id on login and invalidate on logout; set
`HttpOnly`/`Secure`/`SameSite`; CSPRNG single-use expiring reset tokens; rate-limit + lockout keyed by
account with exponential backoff and a DoS-safe recovery path; enforce MFA.
