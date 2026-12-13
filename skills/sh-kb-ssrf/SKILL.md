---
name: sh-kb-ssrf
description: "Knowledge base for finding Server-Side Request Forgery - when the server makes outbound requests to attacker-controlled destinations. Use when hunting SSRF or reviewing URL/host inputs that reach HTTP/network clients, renderers, or importers. CWE-918, OWASP A10:2021-SSRF."
---

# Server-Side Request Forgery (SSRF) - Hunter Knowledge Base

The server fetches a URL the attacker controls, letting them reach internal services, cloud metadata, or
the loopback interface from the server's trusted position.

## When to hunt this
Features that fetch remote resources: webhooks, URL preview/unfurl/oEmbed, image/PDF fetchers, import-from-URL,
SSO/OIDC discovery (`jwks_uri`, issuer, SAML metadata URL), PDF/HTML renderers, avatar-by-URL, proxy and
image-optimizer endpoints (e.g. Next `remotePatterns`), RSS/feed import, git/package fetch by URL,
integrations with user-set base URLs, XML/SVG with remote refs, media processing (ffmpeg/ImageMagick
reading `http`/playlist/`url(` references).

## Procedure (do these in order)

Work through every step. Write each hit into your work list as `file:line`, and close each one as
`found`, `clean` or `inconclusive` before you finish.

1. **Find the outbound clients.** Run (Graft form: `graft grep "<same pattern>" --json`):

   ```bash
   grep -rnE "requests\.(get|post|put|patch|delete|head|request)\(|urlopen\(|httpx\.|aiohttp|urllib3|fetch\(|axios|got\(|http\.(Get|Post|NewRequest)|HttpClient|RestTemplate|WebClient|OkHttpClient|curl_exec|file_get_contents\(|URI\.open|Net::HTTP|open-uri" <source folders>
   ```

2. **Find the renderers and processors that fetch by themselves.** Run:

   ```bash
   grep -rnEi "wkhtmltopdf|puppeteer|playwright|page\.goto|setContent|weasyprint|imagemagick|convert |ffmpeg|svg|oembed|unfurl" <source folders>
   ```

3. **Classify the destination of each hit.** Read the URL argument and write one of: `constant`
   (literal or config value only), `path-only` (constant host, user part after the first `/`),
   `host` (user controls the host or the whole URL). `constant`: close as `clean`.
4. **Trace the user part back** to a request value or a stored value. One hop per assignment.
5. **Find the guard.** Look between the source and the client call for a scheme check, a host
   allowlist, DNS resolution with an IP range check, and the redirect setting. Write down which exist
   and their lines.
6. **Rate the guard** with the decision table. These do not count as guards: a blocklist of names or
   IPs, `startswith`/`endswith`/`in` on the host string, a check of only the first URL when redirects
   are followed, a check done by a different URL parser than the client uses.
7. **Redirects.** Python `requests`, Go `http.Client`, Node `fetch` and axios follow redirects by
   default; PHP curl only with `CURLOPT_FOLLOWLOCATION`; `httpx` does not. Write "redirects followed:
   yes/no" in the hop for the client call.
8. **What comes back.** Write one of: `full` (body returned), `partial` (status, size, title, timing),
   `blind`. It sets the severity row.
9. **Second order.** Find URLs that are stored and fetched later:
   `grep -rnEi "(webhook|callback|avatar|feed|import|endpoint)_?url" <source folders>`. For each field,
   find the write (is it validated at save time?) and the worker, cron job or retry that reads it. A
   check at save time does not cover a DNS change before the fetch.
10. **Siblings and variants.** Open every caller of the fetch helper you found, the worker next to the
    request path, and the other fetch features (preview, import, export to PDF). Log each one.

## Finding or not (decision table)

Take the first row that matches.

| What the code shows | Outcome |
|---|---|
| User controls the host or whole URL; no guard at all | `candidate`, confidence 80+ |
| User controls the host; the guard is a name or IP blocklist, a `startswith`/`endswith`/substring test, or a scheme-only check | `candidate`, confidence 80+; name the weak guard |
| A host allowlist or IP check exists, but redirects are followed and not re-checked | `candidate`, confidence 80+ |
| The check parses the URL one way (regex, manual split) and the client another | `candidate`, confidence 50 to 79 |
| IP range check after DNS resolution exists, but the request is made by host name again (rebinding window), or only A records are checked | `candidate`, confidence 50 to 79 |
| `path-only`, and the user part can contain `@`, `//`, `\` or `..` before it is joined | `candidate`, confidence 50 to 79 |
| A stored URL is fetched by a worker and you could not find the save-time or fetch-time check | `inconclusive: check for <field> not found` |
| Destination is a constant, or a constant base plus a user part that is an integer or matches a strict pattern | `clean`; name the cast or pattern |
| Scheme allowlist, plus a public-IP check on every resolved record, plus the request pinned to the checked address, plus redirects off or re-checked | `clean`; name each line |
| The URL is only used in the browser (returned to the page, never fetched by the server) | `clean` for this class; note it for `open-redirect` or `xss` |
| Otherwise | `inconclusive: <what you could not read>` |

## Worked example

`app/webhooks.py`, lines 8 to 18. There is a check before the fetch, so a quick read calls it guarded.

```python
 8  BLOCKED = ("localhost", "127.0.0.1", "169.254.169.254")
 9
10  @bp.route("/api/webhooks/test", methods=["POST"])
11  @login_required
12  def test_webhook():
13      url = request.json["url"]
14      host = urlparse(url).hostname or ""
15      if host in BLOCKED:
16          abort(400)
17      resp = requests.post(url, json={"ping": True}, timeout=5)
18      return jsonify(status=resp.status_code, body=resp.text[:2000])
```

Step 3: destination class `host` (the whole URL is the user's).

| Hop | Where | What happens to the value |
|---|---|---|
| 1 | app/webhooks.py:13 | `url` read from the JSON body |
| 2 | app/webhooks.py:15 | host compared with three literal names; no resolution, no range check |
| 3 | app/webhooks.py:17 | `requests.post` to the user URL; redirects followed: yes |
| 4 | app/webhooks.py:18 | response returned: `full` |

Decision table: the guard is a name blocklist: row 2, `candidate`, confidence 80+. It misses `[::1]`,
`0.0.0.0`, `2130706433`, private ranges, a DNS name that resolves inside, and a redirect. Internal
access with the response returned and a login needed: severity `high`. The finding line:

```json
{"id": "SH-SSRF-001", "class": "ssrf", "title": "SSRF in POST /api/webhooks/test: user URL fetched behind a three-name blocklist", "severity": "high", "cwe": ["CWE-918"], "owasp": ["A10:2021-Server-Side Request Forgery"], "file": "app/webhooks.py", "line": 17, "source": "app/webhooks.py:13 request.json[\"url\"] - JSON body, any logged-in user", "sink": "app/webhooks.py:17 requests.post(url, ...) - whole URL from the user, redirects followed", "data_flow": [{"file": "app/webhooks.py", "line": 13, "note": "url read from the JSON body"}, {"file": "app/webhooks.py", "line": 15, "note": "host compared with three literal names only; no DNS resolution, no IP range check"}, {"file": "app/webhooks.py", "line": 17, "note": "requests.post sends to the user URL and follows redirects by default"}, {"file": "app/webhooks.py", "line": 18, "note": "status and the first 2000 characters of the response go back to the caller"}], "why_it_matters": "A logged-in user can make the server call internal addresses and read the responses, because the blocklist misses other spellings of loopback, private ranges, DNS names that point inside, and redirects.", "payload": "{\"url\": \"http://[::1]:8080/admin\"}", "mitigation": "Allow only http and https, resolve the host, reject loopback, private, link-local and metadata addresses for every A and AAAA record, connect to the checked address, and pass allow_redirects=False or re-check each hop.", "evidence": "app/webhooks.py:17\nresp = requests.post(url, json={\"ping\": True}, timeout=5)\napp/webhooks.py:15\nif host in BLOCKED:\nNot checked: whether the deployment can reach a cloud metadata address.", "confidence": 85, "status": "candidate"}
```

The safe near-twin also calls `requests` with a built URL, so a pattern matcher flags it. The host is
a constant and the user part is an integer:

```python
31  def fetch_invoice(invoice_id):
32      url = f"{current_app.config['BILLING_API']}/v1/invoices/{int(invoice_id)}"
33      return requests.get(url, timeout=5).json()
```

```
## [ssrf] app/billing.py - 2026-01-15T10:40:00Z
- technique: grep requests.*; classified the destination of each call
- scope: app/billing.py fetch_invoice and its two callers
- result: clean
- notes: host is the config constant BILLING_API (app/billing.py:32); the only user part is int-cast on the same line, so it cannot change host, scheme or path
```

## Severity for this class

| What the request can reach | Severity |
|---|---|
| Cloud metadata or instance credentials, or an internal admin or control API with no login of its own | critical |
| Internal network services, response returned (`full`) | high (medium when a login is needed) |
| Internal network, `partial` or `blind` only (port and host discovery, side effects) | medium |
| Only public hosts can be reached (egress filtered), no internal access shown | low |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sources
Any user-supplied URL/host/IP/port: request params/body, redirect targets, `Location` following,
filenames that become URLs, hostnames in config uploaded by users, **stored URLs fetched later by a job or
worker** (second-order), headers used to build URLs (`Host`, `X-Forwarded-Host`, `Referer`), and URLs found
inside fetched content (HTML `<img>`/`<link>` that a renderer then loads).

## Sinks (grep targets)
- **Python**: `requests.get/post(`, `urllib.request.urlopen(`, `httpx.`, `aiohttp`, `urllib3`, `pycurl`.
- **JS/TS**: `fetch(`, `axios(`, `http.get/request(`, `got(`, `node-fetch`, `request(`, `puppeteer`/`playwright` `page.goto(`.
- **Java**: `URL(...).openConnection()`, `HttpClient.send(`, `RestTemplate`, `WebClient`, `OkHttpClient`, `Jsoup.connect(`.
- **Go**: `http.Get/Post(`, `http.NewRequest(`, `http.Client{}.Do(`. **PHP**: `curl_exec`, `file_get_contents($url)`,
  `fopen`, `SoapClient`. **Ruby**: `Net::HTTP`, `open-uri` `URI.open(user)`, `Faraday`, `HTTParty`.
  **.NET**: `HttpClient`, `WebClient`, `WebRequest.Create`.
- Also: SVG/XML parsers, PDF generators (wkhtmltopdf/headless Chrome - also `file://` and in-page JS fetches),
  image libraries fetching remote, `git clone <user-url>`, `curl`/`wget` shelled out.

## Payloads / PoC
- Cloud metadata: `http://169.254.169.254/latest/meta-data/iam/security-credentials/` (AWS; IMDSv2 needs a
  prior `PUT` for a token header, so a GET-only SSRF fails against IMDSv2-enforced hosts),
  `http://metadata.google.internal/computeMetadata/v1/` (GCP, header `Metadata-Flavor: Google`),
  `http://169.254.169.254/metadata/instance?api-version=2021-02-01` (Azure, header `Metadata: true`).
  Others: ECS task credentials at `169.254.170.2`, Kubernetes API `kubernetes.default.svc`, kubelet `:10250`.
- Internal scan: `http://127.0.0.1:<port>/`, `http://localhost/admin`, internal hostnames; unauthenticated
  Docker API, Consul, Redis, Elasticsearch, admin consoles.
- Bypasses: `http://0/`, `http://0177.0.0.1`, `http://0x7f.1`, `http://127.1`, `http://2130706433` (decimal IP),
  `http://localhost.` (trailing dot), wildcard DNS names that resolve to `127.0.0.1` (`127.0.0.1.nip.io`),
  redirect chains (allowed host 302s to internal), DNS rebinding, `http://[::]`, `http://[::1]`,
  `http://[::ffff:127.0.0.1]`, `http://[::ffff:7f00:1]` (IPv4-mapped IPv6), AAAA-only records when only A is checked.
- Non-HTTP schemes: `file://`, `gopher://` (craft raw TCP to Redis/SMTP), `dict://`, `ftp://`.
- **DNS rebinding**: a name with a very short TTL answers a public IP to the validator, then an internal IP
  to the fetch (check-then-use gap). Real fix is to connect to the already-validated IP.
- **URL-parser confusion** (differential parsing, per Orange Tsai's research): if the validator and the
  actual HTTP client parse the URL with different libraries/standards, craft a URL both parse differently -
  e.g. `http://expected-host\@evil.com` (backslash before `@`): WHATWG-URL-based parsers normalize `\` to
  `/` and treat `evil.com` as the host, while an RFC-3986-only parser may read `expected-host` as the
  userinfo host. Also test embedded credentials (`http://expected-host@evil.com`), `http://evil.com#@expected-host`,
  and mixed-case/percent-encoded hosts if the validator and the fetch call use different URL parsers.
- PoC: point the fetcher at a collaborator/attacker host and confirm the server connects (out-of-band).

## Variant hunting
- Grep the shared HTTP helper (`fetch_url`, `httpClient`, `download`) and every caller; one guarded entry
  point with an unguarded sibling is the usual pattern.
- Sibling features that take a URL: webhook test button, import, avatar, preview, PDF/screenshot export,
  OIDC/SAML config, "test connection" in integrations, plugin/theme install, link-checker, RSS/podcast.
- Same logic via other transports: shelled `curl`/`wget`/`git`, headless browser, XML/SVG/Office parsers (`xxe`).
- Second-order: URLs stored by one endpoint and fetched by a cron/queue worker with different (weaker) validation.
- Redirect-following clients elsewhere with the guard on the initial URL only.

## False-positive filters
- Destination is a hardcoded/allowlisted host or a fixed base URL with only a path from the user. Still check
  that the user part cannot rewrite the host (`@`, `//`, `\`, `..`) or inject query/scheme changes.
- A real SSRF guard runs: scheme allowlist (`https` only) **and** resolved-IP range check **after** DNS
  resolution (all A and AAAA records), with redirects disabled or re-validated per hop, and the request made
  to the validated IP (validating the string before resolving is bypassable).
- The validation step and the fetch step use the **same** URL-parsing library/call to extract the host (no
  parser-confusion gap) - if they differ (e.g. a regex/manual parse for the allowlist check vs. the
  language's URL/HTTP-client parser for the actual request), still flag even with an allowlist present.
- Egress is network-restricted to specific hosts (note as mitigation, still flag if the code guard is absent).
- Weak guards that still count as findings: string blocklists of `127.0.0.1`/`localhost`, host checks with
  `startswith`/`endswith`/`in` (`example.com.evil.net`, `evilexample.com`), checks of only A records, checks
  only on the initial URL, port-only or scheme-only checks.
- Evidence for a real finding: user input reaches the host portion of the request, the client can reach
  internal ranges from where the code runs, and no per-hop post-DNS IP check intervenes. A user-controlled URL
  fetched only client-side (browser) is not SSRF.

## CWE / OWASP
CWE-918. OWASP A10:2021-SSRF. Severity: use the table in "Severity for this class" above.

## Chaining hints
SSRF -> cloud metadata -> IAM credentials -> account/infra takeover; SSRF -> internal unauth admin API ->
RCE; SSRF + gopher -> Redis/DB command exec; pairs with `open-redirect` (to bypass allowlists) and XXE;
SSRF read of internal config -> `secrets`.

## Detection signals (for defenders)
- **Egress proxy / firewall / VPC flow logs** (source workload, destination IP and port, bytes): an
  application or web-tier host connecting to link-local `169.254.169.254`, loopback aliases, RFC1918 ranges,
  or ports like 2375, 6379, 9200, 10250 that it never uses; a burst of connections to many internal
  addresses or ports from one workload (internal scan).
- **DNS logs** (query name, answer, TTL, client): the app resolving a name whose answer is private or
  link-local; the same name returning different answers within seconds at a very low TTL (rebinding); lookups
  of unfamiliar domains immediately after a request carrying a URL parameter (out-of-band callbacks).
- **Web/WAF logs**: URL-valued parameters containing IP literals, decimal/hex/octal hosts, bracketed IPv6,
  `metadata`, `localhost`, or non-http schemes (`gopher://`, `file://`).
- **Cloud audit logs** (CloudTrail, GCP and Azure activity logs): instance-role or workload credentials used
  from an IP outside the instance or its VPC, shortly after anomalous app traffic (credential theft via
  metadata); IMDS token requests from a web server process (EDR process and network events).
- **Behavior-based ideas**: (1) baseline the destination set per app tier and alert on first-seen internal or
  link-local destinations from a request-handling process; (2) alert when credentials issued to a role are
  used from a new source network within minutes of a metadata-service access.
- ATT&CK: T1190 Exploit Public-Facing Application; T1552.005 Unsecured Credentials: Cloud Instance Metadata
  API; T1046 Network Service Discovery (internal scanning); T1078.004 Valid Accounts: Cloud Accounts.

## Mitigation
Allowlist destinations (scheme + host); resolve DNS then verify every resolved IP (A and AAAA) is public
and not in blocked ranges, connect to that IP, and re-check on each redirect (or disable redirects); drop
non-HTTP schemes; isolate egress; use a dedicated metadata-blocking proxy; enforce IMDSv2 on AWS with a low
hop limit; do not return raw upstream responses to users.
