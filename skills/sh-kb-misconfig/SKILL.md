---
name: sh-kb-misconfig
description: "Knowledge base for finding security misconfiguration in application and infrastructure code - permissive CORS, weak headers and cookie flags, debug mode and verbose errors in production, default credentials, exposed admin and actuator endpoints, directory listing, and permissive Terraform, CloudFormation, Kubernetes, Helm, Docker and compose settings. Use when hunting config-level weaknesses or reviewing IaC and framework settings. CWE-16, CWE-942, CWE-1004, CWE-614, CWE-732, CWE-489, CWE-209, CWE-250, OWASP A05:2021-Security Misconfiguration."
---

# Security Misconfiguration - Hunter Knowledge Base

The code is fine, the settings are not: a default left on, a guard turned off, a scope widened. The bug sits in
config files, framework settings, IaC and container specs, so hunt by reading them against a secure baseline
and asking whether the **production** value is the insecure one.

## When to hunt this
Always present: framework settings files, env and sample configs, reverse proxy configs, Dockerfiles and compose,
Kubernetes manifests and Helm charts, Terraform, CloudFormation, Pulumi, Ansible, serverless configs. Find the
production overlay: `settings/prod.py`, `application-prod.yml`, `values-prod.yaml`, `*.tfvars`, `.env.production`.
A dev-only setting in a dev file is not a finding; the same setting in a shared base file or the prod overlay is.

## Procedure (do these in order)

A setting is a finding only for the value that is **in effect in production**. For every hit write
three things: the setting, its effective value (including the default when the key is missing), and
which environment the file belongs to. Close each one as `found`, `clean` or `inconclusive`.

1. **List the configuration surfaces.** Run:

   ```bash
   find . \( -name "settings*.py" -o -name "config*.py" -o -name "application*.yml" -o -name "application*.properties" -o -name "appsettings*.json" -o -name "*.tf" -o -name "*.tfvars" -o -name "Dockerfile*" -o -name "docker-compose*.yml" -o -name "values*.yaml" -o -name "nginx*.conf" -o -name ".env*" \) -not -path "*/node_modules/*" -not -path "*/.git/*"
   ```

   Mark each file `prod`, `dev/test` or `shared`. Use the file name, the deploy scripts, the CI
   pipeline and Helm or Kustomize overlays as proof, and write the proof down.
2. **Sweep the application settings.** Run (Graft form: `graft grep "<same pattern>" --json`):

   ```bash
   grep -rnEi "debug *[=:] *(true|1|on)|allow_?origins?|AllowAnyOrigin|Access-Control-Allow|allow_credentials|supports_credentials|ALLOWED_HOSTS|SESSION_COOKIE|cookie.*(secure|httponly|samesite)|csrf.*(disable|exempt|false)|verify *= *False|rejectUnauthorized|exposure\.include|autoindex|X-Frame-Options|Content-Security-Policy|Strict-Transport-Security" --exclude-dir=node_modules --exclude-dir=.git .
   ```

3. **Sweep the infrastructure code.** Run:

   ```bash
   grep -rnE "0\.0\.0\.0/0|::/0|privileged: *true|hostPath|hostNetwork: *true|runAsUser: *0|allowPrivilegeEscalation: *true|publicly_accessible *= *true|public-read|acl *= *\"public|\"Action\": *\"\*\"|actions *= *\[\"\*\"\]|\"Resource\": *\"\*\"|encrypted *= *false|storage_encrypted *= *false|USER +root|--no-verify" --exclude-dir=node_modules --exclude-dir=.git .
   ```

4. **Resolve the effective value of each hit.** Read how the value is set: a literal, an environment
   lookup with a default (`os.environ.get("DEBUG", "True")` is on unless someone turns it off), a
   module variable with a default, an overlay that replaces it. Write the value production gets.
5. **CORS: read the decision code, not only the setting.** Find where `Access-Control-Allow-Origin`
   is set. Write: is it `*`, a fixed list, or copied from the request `Origin` (reflected, or matched
   by `startswith`/`endswith`/a loose regex)? Is `Allow-Credentials` true? Then find how the API
   authenticates: a cookie (find its `SameSite` value) or an `Authorization` header.
6. **Exposure: put the pieces together.** For each debug page, admin console, actuator, metrics or
   database port you found, check three things: does a route, ingress or load balancer reach it, does
   a security group or network policy allow it from outside, and is there authentication in front?
   All three open: candidate. One closed: note which one protects it.
7. **Missing settings (the missing-check step).** Compare with the framework's baseline list in the
   sections below. A missing key takes the framework default: look the default up in that list before
   you call it a finding. For session cookies check `Secure`, `HttpOnly` and `SameSite`.
8. **Environments (second order).** Compare the base file with each overlay. A safe production
   overlay can sit on an unsafe base that another environment or a new service inherits; an unsafe
   overlay can undo a safe base. Module defaults (`variables.tf`) count as the value when the caller
   passes nothing.
9. **Siblings and variants.** The same resource block is usually copied: grep the resource type or the
   setting name across all services, modules and environments, and log each one.

## Finding or not (decision table)

Take the first row that matches.

| What the configuration shows | Outcome |
|---|---|
| `Access-Control-Allow-Origin` reflects the request origin (or a loose match) with `Allow-Credentials: true`, on an API that authenticates by cookie with `SameSite=None` | `candidate`, confidence 80+ |
| The same, with a cookie that is `SameSite=Lax` or `Strict`, or whose `SameSite` you could not find | `candidate`, confidence 50 to 79 (sibling subdomains still qualify); say what you found |
| Debug mode, an interactive debugger, or an unauthenticated admin, actuator or metrics endpoint, effective in `prod` and reachable (step 6: all three open) | `candidate`, confidence 80+ |
| The same, but the effective production value or the network path could not be confirmed | `candidate`, confidence 50 to 79, or `inconclusive: production value of <setting> not found` |
| Storage, database or cache that is public (`public-read`, `publicly_accessible = true`, `0.0.0.0/0` on a database, cache, SSH or admin port) | `candidate`, confidence 80+ |
| IAM or role policy with `Action: *` or `Resource: *` attached to a workload that takes untrusted input | `candidate`, confidence 80+ |
| Container that is privileged, runs as root, mounts the host or the container socket | `candidate`, confidence 50 to 79 (80+ when the workload is reachable from outside) |
| Session cookie without `Secure` or `HttpOnly`; TLS verification switched off in shipped code; default credentials in a shipped config | `candidate`, confidence 80+ |
| Missing hardening headers only (CSP, HSTS, frame options), no request size or rate limit, a version banner: no attack with a gain can be written | not a finding: write `- hardening: <one sentence> (<file>:<line>)` in the ledger block |
| The setting is in a `dev/test` file and production overrides it; you can cite the override | `clean`; cite it |
| `*` origin on a public, read-only endpoint with no credentials; `0.0.0.0/0` on ports 80 or 443 of a public web tier; an intentionally public static bucket | `clean`; note "intended" |
| A management endpoint bound to localhost or a private network with authentication in front | `clean`; name what protects it |
| Otherwise | `inconclusive: <which effective value or network path you could not establish>` |

## Worked example

`app/__init__.py`, lines 18 to 24. There is no `*` anywhere, so a check for wildcard origins passes it.

```python
18  @app.after_request
19  def add_cors(resp):
20      origin = request.headers.get("Origin")
21      if origin:
22          resp.headers["Access-Control-Allow-Origin"] = origin
23          resp.headers["Access-Control-Allow-Credentials"] = "true"
24      return resp
```

Step 4: registered on the application for every response; no environment switch; file is `shared`.
Step 5: origin is reflected; credentials true; the API uses the session cookie, and
`app/config.py:9` sets `SESSION_COOKIE_SAMESITE = "None"`.

| Hop | Where | What happens |
|---|---|---|
| 1 | app/__init__.py:20 | `Origin` read from the request |
| 2 | app/__init__.py:22 | copied into `Access-Control-Allow-Origin`, no list |
| 3 | app/__init__.py:23 | `Access-Control-Allow-Credentials: true` for every origin |
| 4 | app/config.py:9 | session cookie is `SameSite=None`, so it is sent cross-site |

Decision table: row 1, `candidate`, confidence 80+. Any site can read a logged-in user's API
responses: severity `high`. The finding line:

```json
{"id": "SH-MISCONFIG-001", "class": "misconfig", "title": "CORS reflects any Origin with credentials allowed on a cookie-authenticated API", "severity": "high", "cwe": ["CWE-942"], "owasp": ["A05:2021-Security Misconfiguration"], "file": "app/__init__.py", "line": 22, "source": "app/__init__.py:20 request.headers.get(\"Origin\") - set by whichever site makes the browser request", "sink": "app/__init__.py:22 Access-Control-Allow-Origin set to that value, with Allow-Credentials true on line 23", "data_flow": [{"file": "app/__init__.py", "line": 20, "note": "Origin header read from the request"}, {"file": "app/__init__.py", "line": 22, "note": "copied into Access-Control-Allow-Origin with no comparison against a list"}, {"file": "app/__init__.py", "line": 23, "note": "Access-Control-Allow-Credentials set to true for every origin"}, {"file": "app/config.py", "line": 9, "note": "SESSION_COOKIE_SAMESITE = \"None\": the session cookie is sent on cross-site requests"}], "why_it_matters": "Any web site a logged-in user visits can call the API with the user's session cookie and read the responses, for example account data.", "payload": "From https://attacker.example: fetch(\"https://app.example/api/me\", {credentials: \"include\"}).then(r => r.text())", "mitigation": "Set Access-Control-Allow-Origin only when the Origin is in a fixed allowlist from configuration (exact match), add Vary: Origin, and send Allow-Credentials only for those origins.", "evidence": "app/__init__.py:22\nresp.headers[\"Access-Control-Allow-Origin\"] = origin\napp/__init__.py:23\nresp.headers[\"Access-Control-Allow-Credentials\"] = \"true\"\nNot checked: a reverse proxy that might rewrite these headers.", "confidence": 85, "status": "candidate"}
```

The safe near-twin sets the same two headers. An exact-match allowlist makes it clean:

```python
20      origin = request.headers.get("Origin")
21      if origin in current_app.config["CORS_ALLOWED_ORIGINS"]:
22          resp.headers["Access-Control-Allow-Origin"] = origin
23          resp.headers["Access-Control-Allow-Credentials"] = "true"
24          resp.headers["Vary"] = "Origin"
```

```
## [misconfig] app/__init__.py - 2026-01-15T13:25:00Z
- technique: grep Access-Control-Allow; read the origin decision code and the cookie settings
- scope: app/__init__.py add_cors (all responses), app/config.py cookie settings
- result: clean
- notes: origin is echoed only when it is in the fixed list CORS_ALLOWED_ORIGINS (exact match, app/__init__.py:21), with Vary: Origin (:24); the list in app/config.py:14 holds two https origins of the same product
```

## Severity for this class

| What the setting exposes | Severity |
|---|---|
| An unauthenticated debugger, admin or management endpoint reachable from outside; a public bucket or database with sensitive data; wildcard IAM on a workload reachable from outside | critical |
| Credentialed CORS reflection on a cookie API; default credentials on a reachable service; TLS verification off for calls that carry credentials; a privileged container reachable from outside | high |
| Session cookie without `Secure` or `HttpOnly`; verbose errors or stack traces to clients; unencrypted storage with sensitive data; privileged or root container with no outside path | medium |
| Directory listing of non-sensitive files | low |
| Missing hardening headers, version banners, no size or rate limit | not a finding (a `- hardening:` ledger line) |

Each row already says who can reach it. The table follows `<plugin_root>/references/severity-rubric.md`
section 1, which wins where they differ. This is the hunter's first severity; the verifier sets the
final one from CVSS.

## Sources (what controls the setting)
Config files and environment variables, command-line flags in Dockerfile `CMD` and manifests, IaC variables and
defaults, Helm `values.yaml` defaults, framework defaults when a setting is absent, and sample configs that
operators copy verbatim. Sample files (`config.example.*`) matter when the docs tell users to deploy them.

## Application and web configuration (grep targets)
- **CORS**: reflecting `Origin` into `Access-Control-Allow-Origin` together with
  `Access-Control-Allow-Credentials: true`; allowing the `null` origin; allowlist checks by `startsWith`,
  `endsWith`, `contains` or a loose regex (`evilexample.com`, `example.com.evil.net`); `cors()` or
  `CORS(app)` with defaults, `allow_origins=["*"]`, `AllowAnyOrigin()`, `@CrossOrigin` with no origins,
  `CORS_ALLOW_ALL_ORIGINS = True`. A literal `*` with credentials is rejected by browsers, but `*` on an
  endpoint that serves private data without cookies (internal network, token in header) can still matter.
- **Cookies and sessions**: `Secure`, `HttpOnly` and `SameSite` absent or false on session and auth cookies
  (`SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `cookie: { secure: false }`, `httpOnly: false`,
  `SameSite=None` without need); long or non-expiring sessions; weak or default `secret_key` values.
- **Headers**: missing `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`,
  framing control (`X-Frame-Options` or CSP `frame-ancestors`), `Referrer-Policy`; CSP with `unsafe-inline`,
  `unsafe-eval` or wildcard script sources; `Server` and `X-Powered-By` disclosure (low). Check helmet,
  `SecurityMiddleware`, `SECURE_*` settings, nginx and Apache `add_header` for the real set.
- **Debug and error detail**: Django `DEBUG = True`, `ALLOWED_HOSTS = ["*"]`; Flask `app.run(debug=True)` or
  `FLASK_DEBUG` (the Werkzeug debugger can execute code); Laravel `APP_DEBUG=true`; Rails
  `consider_all_requests_local`; ASP.NET `UseDeveloperExceptionPage`, `customErrors mode="Off"`; PHP
  `display_errors=On`; Express returning `err.stack`; Spring `server.error.include-stacktrace=always`;
  GraphQL introspection and playgrounds, Swagger UI, `/debug`, `/phpinfo`, profilers enabled in production.
- **Exposed management endpoints**: Spring Boot `management.endpoints.web.exposure.include=*` or exposing `env`,
  `heapdump`, `threaddump`, `loggers`, `shutdown`; Django admin on a public path; Jenkins, Tomcat manager, phpMyAdmin,
  Kibana, Grafana, Prometheus, Redis, Elasticsearch, etcd and Docker API on public interfaces with no auth.
- **Defaults and sample credentials**: `admin/admin`, `changeme`, `password`, default DB or broker users,
  seeded admin accounts created in migrations, default API keys or JWT secrets in sample configs (owned by `secrets`: write a ledger note, do not file here).
- **Listing and files**: nginx `autoindex on`, Apache `Options +Indexes`, static roots covering the app dir, `.git`,
  `.env`, backups, source maps served in production.
- **TLS and transport**: `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, TLS 1.0 or 1.1
  or weak ciphers in proxy config, plain HTTP listeners without redirect, wildcard trust of proxies
  (`X-Forwarded-*` accepted from anyone, `TRUSTED_PROXIES=*`).

## Infrastructure as code (grep targets)
- **Terraform and CloudFormation**: S3 `acl = "public-read"` or public access block settings false; a bucket
  policy with `Principal: "*"`; security groups with `0.0.0.0/0` (or `::/0`) on 22, 3389, database and admin ports;
  IAM `Action: "*"` or `Resource: "*"`, `iam:PassRole` on `*`, AdministratorAccess to workloads; RDS
  `publicly_accessible = true`; `storage_encrypted = false`, unencrypted EBS, S3, SQS or SNS; versioning and
  access logging off; CloudTrail or flow logs disabled; metadata service `http_tokens = "optional"`; public
  snapshots or AMIs; Lambda or API Gateway with no authorizer; hardcoded secrets in `.tf` or state.
- **Kubernetes and Helm**: `privileged: true`, `allowPrivilegeEscalation: true`, `hostPath`, `hostNetwork`,
  `hostPID`, `hostIPC`, added capabilities (`SYS_ADMIN`, `NET_ADMIN`), no `runAsNonRoot` or `runAsUser: 0`,
  no `readOnlyRootFilesystem`, no resource limits, `automountServiceAccountToken` left on, `cluster-admin`
  bindings or wildcard RBAC verbs and resources, no `NetworkPolicy` in a namespace, secrets in plain `env`,
  mutable `:latest` images, exposed dashboards, `LoadBalancer` or `NodePort` for internal services, no Pod
  Security admission labels. Helm: insecure defaults in `values.yaml` that templates pass through.
- **Docker and compose**: no `USER` (root), `privileged: true`, mounting `/var/run/docker.sock`, `network_mode:
  host`, published ports on `0.0.0.0` for databases, `cap_add`, secrets in `ENV` or `ARG`, `COPY . .` bringing in
  `.env` and `.git`, `:latest` bases. Build-chain issues belong to `ci-cd`.
- **Other**: Ansible and shell provisioning with `chmod 777`, world-writable paths, `0777` modes in code
  (CWE-732), SSH `PermitRootLogin yes` and `PasswordAuthentication yes`, default database bind to all interfaces.

## PoC templates (illustrative, authorized review only)
- CORS: `curl -s -I -H 'Origin: https://evil.example' https://target/api/me` and look for the origin echoed in
  `Access-Control-Allow-Origin` plus `Access-Control-Allow-Credentials: true`; also try `Origin: null`.
- Debug: request a route that raises an error and look for stack traces, settings dumps or the debugger page.
- Actuator: `GET /actuator/env`, `/actuator/heapdump` (large), `/actuator/health` (usually benign alone).
- Listing: request a directory path and look for an index page; fetch `/.env`, `/.git/HEAD`.
- Cookies: inspect `Set-Cookie` for missing `Secure`, `HttpOnly`, `SameSite`.
- IaC: cite the resource and attribute (`aws_security_group.admin` ingress `0.0.0.0/0` port 22); runtime
  confirmation is optional because the file is the evidence.

## Variant hunting
- Every other environment file, module, chart and region that copies the same resource block.
- Sibling services in a monorepo using the same base image, chart or Terraform module.
- Other cookies, endpoints and CORS paths: admin, API, websocket and static asset routes often differ.
- Same setting through other mechanisms: env var, CLI flag, config server, feature flag.
- Test and demo configs that the Dockerfile or deploy script actually copies into the release image.

## False-positive filters
- The setting is in a dev, test or local-only file that never ships, and production overrides it. Cite the
  override or the deploy path to prove it.
- CORS `*` on a public, unauthenticated, read-only endpoint with no credentials is intended behaviour. Reflected
  origin without credentials and without private data is low.
- The "public" resource is intentionally public (static site bucket, public docs) and holds no sensitive data.
- `0.0.0.0/0` on 80 or 443 for a public web tier is normal; on admin, database or internal ports it is not.
- A privileged container is a required system component (CNI, node agent) in a hardened namespace; note it, but
  confirm it is justified and isolated.
- Internal-only management endpoints bound to localhost or a private network with authentication in front.
- Missing low-value headers alone (`Server`, `X-Powered-By`) are informational, not findings.

## CWE / OWASP
CWE-16 (configuration), CWE-942 (permissive cross-domain policy with untrusted domains), CWE-1004 (cookie without
HttpOnly), CWE-614 (cookie without Secure), CWE-732 (incorrect permission assignment), CWE-489 (active debug
code), CWE-209 (error message with sensitive information), CWE-250 (unnecessary privileges), CWE-548 (directory
listing), CWE-1021 (clickjacking). OWASP A05:2021 Security Misconfiguration. Severity: use the table in
"Severity for this class" above.

## Chaining hints
Credentialed CORS reflection -> cross-site read of authenticated data -> account data theft; debug page -> code execution;
actuator `env` or heapdump -> `secrets` -> database or cloud access; public bucket -> data leak or
`file-upload` and hosted content abuse; privileged pod or wildcard IAM -> cluster or account takeover; missing
frame control -> clickjacking of `csrf`-protected actions.

## Detection signals (for defenders)
- **Web and proxy logs**: requests with `Origin` headers from unfamiliar sites to authenticated routes; hits on
  `/actuator/*`, `/debug`, `/.env`, `/.git/`, `/phpinfo`, `/admin` from outside expected networks; error
  responses with large bodies or stack traces.
- **Cloud audit logs** (CloudTrail, GCP and Azure activity): policy, ACL and security-group changes that open
  `0.0.0.0/0` or public access, bucket policy edits, logging disabled, public snapshot sharing; anonymous
  object reads on buckets that should be private.
- **Kubernetes audit and runtime**: creation of privileged or hostPath pods, new cluster-admin bindings,
  exec into pods, service account token use from unusual sources.
- **Config drift and scanning**: IaC and CSPM drift reports; external scans showing new open ports.
- **Behavior-based ideas**: (1) alert on any change that makes a storage or network resource world-reachable;
  (2) alert on first successful access to a management endpoint from a non-admin source network.
- ATT&CK: T1190 Exploit Public-Facing Application; T1530 Data from Cloud Storage; T1078.001 Valid Accounts:
  Default Accounts.

## Mitigation
Ship secure defaults and fail closed: debug off, generic errors, authenticated and network-restricted admin and
management endpoints, no default credentials. Allowlist CORS origins by exact match and avoid credentials
unless needed. Set Secure, HttpOnly and SameSite on session cookies and a baseline of security headers with a
restrictive CSP. In IaC, deny public access by default, scope security groups and IAM to least privilege,
encrypt and log, and enforce with policy-as-code (OPA, tfsec/checkov class tools, admission control). In
Kubernetes, run non-root, drop capabilities, read-only root filesystem, apply NetworkPolicies and Pod
Security standards. Review config in code review as strictly as code.
