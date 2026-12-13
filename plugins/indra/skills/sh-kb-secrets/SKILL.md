---
name: sh-kb-secrets
description: "Knowledge base for finding hardcoded secrets and sensitive-data exposure - API keys, passwords, tokens, private keys, and connection strings embedded in source/config/CI/IaC/client bundles/git history, or secrets leaked to logs/errors/URLs. Use when hunting secret exposure. CWE-798/259/312/532, OWASP A05/A02:2021."
---

# Hardcoded Secrets & Sensitive Exposure - Hunter Knowledge Base

Credentials embedded in code/config or leaked through logs, errors, or client-visible responses. High
value: a single leaked key can defeat every other control. In this KB never reproduce a real credential:
mask values in notes and reports (`AKIA****`, `<REDACTED>`).

## What to hunt
- **Hardcoded credentials** (CWE-798/259): API keys, passwords, tokens, private keys, DB connection
  strings, cloud keys committed in source, config, Dockerfiles, CI files, IaC, or client bundles.
- **Secrets in client-shipped code**: keys in frontend JS/mobile apps (extractable by anyone). Server
  secrets placed in client-exposed env prefixes (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`), secrets in
  source maps, server props serialized into the page (Next `getServerSideProps` returning a whole config).
- **CI and build config**: `.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`, `.circleci/`, with
  literal tokens in `env:`/`variables:`; Dockerfile `ENV`/`ARG` (persist in image layers and history).
- **IaC and deployment**: Terraform `*.tfvars` and committed `terraform.tfstate` (state holds plaintext
  secrets), Helm `values.yaml`, `docker-compose.yml`, Ansible vars without vault, Kubernetes `Secret`
  manifests (base64 is encoding, not protection), `kubeconfig` files.
- **Tool credential files**: `.env` committed, `.npmrc` (`_authToken`), `.pypirc`, `.netrc`, `.git-credentials`,
  `.aws/credentials`, `.docker/config.json`, service-account JSON (`"type": "service_account"`, `"private_key"`),
  Rails `config/master.key`, Laravel `APP_KEY`, .NET `appsettings*.json`/`web.config` `machineKey`,
  Spring `application*.properties`, Django `SECRET_KEY`, Flask `secret_key`, JWT signing literals (`jwt.sign(x, 'secret')`).
- **Secrets to logs/errors** (CWE-532): logging tokens, passwords, PII, `Authorization`/`Cookie` headers, full
  request bodies; verbose stack traces returned to users; debug endpoints (`phpinfo`, Spring actuator `/env`
  or `/heapdump`, Django `DEBUG=True` pages); `console.log(process.env)`; secrets in URLs (query strings get
  logged/cached/Referer-leaked); error trackers capturing request payloads.
- **Weak storage** (CWE-312): sensitive data stored plaintext at rest; constant encryption keys/IVs in code.
- **Default or shared credentials**: `admin/admin`, seeded accounts, one key reused across environments.

## Procedure (do these in order)

Work through every step. Write each hit into your work list as `file:line`, and close each one as
`found`, `clean` or `inconclusive` before you finish. Never copy a secret value into your notes, the
finding or the ledger: write the name, the file and line, and a masked value. In `evidence`, write
the masked line and then the neighbouring line of the file (the one before or after) copied exactly:
`indra review check` passes when ANY one evidence line occurs word for word in the file near the
cited line, so masking the value is compatible with the check.

1. **Find assignments and provider prefixes.** Run with ignore rules off, so hidden and build folders
   are included (`grep -r` does that; with ripgrep add `-uu`). Graft form: `graft grep "<pattern>" --json`.

   ```bash
   grep -rnEi "(api|secret|access|private|signing|encryption)[_-]?(key|token)|client_secret|passw(or)?d|passphrase|auth_token|BEGIN [A-Z ]*PRIVATE KEY" --exclude-dir=.git --exclude-dir=node_modules <target>
   grep -rnE "AKIA|ASIA|AIza|ghp_|gho_|ghs_|github_pat_|glpat-|sk_live_|rk_live_|xox[baprs]-|SG\.[A-Za-z0-9_-]{16}|npm_[A-Za-z0-9]{20}|pypi-|eyJ[A-Za-z0-9_-]{10}" --exclude-dir=.git --exclude-dir=node_modules <target>
   ```

2. **Find connection strings and credentials in URLs.** Run:

   ```bash
   grep -rnE "(mongodb(\+srv)?|postgres(ql)?|mysql|redis|amqp|https?)://[^/ :@\"']+:[^/ @\"']+@" --exclude-dir=.git --exclude-dir=node_modules <target>
   ```

3. **Classify each hit by reading its line.** Write one of: `literal` (a quoted value), `fallback`
   (a literal used as the default of an environment or vault lookup), `lookup` (environment, vault or
   secret manager only), `placeholder` (`changeme`, `xxx`, `example`, `<...>`, empty), `public by
   design` (publishable key, client id, public certificate). `lookup` and `placeholder`: close as `clean`.
4. **Decide whether a `literal` or `fallback` is real.** It is real when it is long (16 characters or
   more) and random-looking, or matches a provider prefix from step 1, or is a private key block, or
   is a password in a connection string to a non-local host. Then pick the row in the decision table.
5. **Find what the value opens.** Run `grep -rn "<variable name>" <target>` and write where it is used:
   which service, signing or encryption. This is the sink and it sets the severity.
6. **Where it ships.** Check CI files, Dockerfiles (`ARG`, `ENV`, `COPY .env`), IaC (`variables.tf`
   defaults, `*.tfvars`, Helm `values.yaml`, Kubernetes `Secret` manifests with base64 values) and
   client bundles (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` variables, source maps). A server secret behind
   a client-exposed prefix is a finding.
7. **Logs and errors (the missing-check step).** Run
   `grep -rnEi "(log|logger|print|console)\S*\(.*(token|password|secret|authorization|headers|cookie)" <source folders>`.
   A secret or a whole header map written to a log, or an exception detail returned to the client, is
   a candidate.
8. **Git history (second order).** For each real hit and each secret-looking file name, run
   `git log --all --oneline -S'<variable name>' -- <file>` and
   `git log --all --diff-filter=D --name-only --format= | grep -Ei "\.env|\.pem|\.key|credentials|secret"`.
   A value removed from the current tree is still exposed: report it and say it must be rotated.
9. **Siblings and variants.** The same value is often copied: grep a short masked part of the name
   (never the value) across config, CI, compose files and tests, and check the files next to the hit
   (`.env.production` next to `.env.example`).

## Finding or not (decision table)

Take the first row that matches.

| What the file shows | Outcome |
|---|---|
| A private key block, or a value with a provider prefix, committed in the tree or in git history | `candidate`, confidence 80+ |
| A long random-looking `literal` assigned to a credential name and used to reach a service, sign or encrypt | `candidate`, confidence 80+ |
| A `fallback`: environment lookup whose default is a long random-looking literal | `candidate`, confidence 80+; say "used when the variable is not set" |
| A password inside a connection string to a host that is not local | `candidate`, confidence 80+ |
| A server-side secret under a client-exposed prefix, or inside a built client bundle or source map | `candidate`, confidence 80+ |
| A secret, token or full header map written to a log or returned in an error | `candidate`, confidence 50 to 79 (80+ when the log line is on a normal request path) |
| A credential-looking literal in a test, fixture or example file | `candidate`, confidence under 50, severity low; say why it might be live, or `clean` when it is obviously fake |
| `lookup` only, or a `placeholder` | `clean`; note which |
| `public by design`: publishable key, OAuth client id, public certificate, browser key restricted by referrer | `clean`; note "public by design" |
| An encrypted value (sops, Ansible vault, sealed secret), a hash, a UUID, a lockfile integrity value | `clean`; name what it is |
| Otherwise | `inconclusive: <what you could not tell, for example "cannot tell whether the value is live">` |

## Worked example

`app/config.py`, lines 5 to 10. Line 9 reads the environment, so a scanner that skips environment
lookups passes it. Line 8 looks like a key, so the same scanner flags it.

```python
 5  import os
 6
 7  DATABASE_URL = os.environ["DATABASE_URL"]
 8  STRIPE_PUBLISHABLE_KEY = "pk_test_PLACEHOLDER_NOT_A_KEY"
 9  JWT_SECRET = os.environ.get("JWT_SECRET", "<REDACTED: 32 random-looking characters in the real file>")
10  JWT_ALGORITHM = "HS256"
```

Step 3: line 7 `lookup` (clean); line 8 `public by design` (clean); line 9 `fallback`.
Step 5: `grep -rn "JWT_SECRET"` shows `app/auth.py:22` signs session tokens with it.

| Hop | Where | What happens to the value |
|---|---|---|
| 1 | app/config.py:9 | literal default used when `JWT_SECRET` is not set |
| 2 | app/auth.py:22 | session tokens signed with it |
| 3 | app/auth.py:31 | tokens verified with the same value |

Decision table: `fallback` with a long random-looking literal: row 3, `candidate`, confidence 80+.
It signs session tokens, and nothing in the repository shows that production sets the variable:
severity `high`. In `evidence`, mask the value and add the next line of the file, copied exactly, so
that `indra review check` can match the file without the secret being repeated. If that next line
holds a secret too, mask it as well and copy the nearest line that holds none. The finding line:

```json
{"id": "SH-SECRETS-001", "class": "secrets", "title": "Hardcoded fallback for the JWT signing key in app/config.py", "severity": "high", "cwe": ["CWE-798"], "owasp": ["A05:2021-Security Misconfiguration"], "file": "app/config.py", "line": 9, "source": "app/config.py:9 literal default of os.environ.get(\"JWT_SECRET\", ...) - readable by anyone with the repository", "sink": "app/auth.py:22 jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM) - signs session tokens", "data_flow": [{"file": "app/config.py", "line": 9, "note": "JWT_SECRET takes a literal default when the environment variable is not set"}, {"file": "app/auth.py", "line": 22, "note": "tokens signed with config.JWT_SECRET"}, {"file": "app/auth.py", "line": 31, "note": "tokens verified with the same value"}], "why_it_matters": "Where JWT_SECRET is not set, anyone who has read the repository can sign a token for any user, including an administrator.", "payload": "A token signed with the committed default value and {\"sub\": \"<admin user id>\"}", "mitigation": "Remove the default: read os.environ[\"JWT_SECRET\"] and fail at start-up when it is missing. Rotate the value, because it is in the git history.", "evidence": "app/config.py:9\nJWT_SECRET = os.environ.get(\"JWT_SECRET\", \"****\")  (value masked; 32 characters, mixed case and digits)\napp/config.py:10\nJWT_ALGORITHM = \"HS256\"\nNot checked: whether production sets JWT_SECRET (no deployment files in the repository).", "confidence": 85, "status": "candidate"}
```

The safe near-twin of line 9, and the ledger block for the whole file once it is fixed:

```python
 9  JWT_SECRET = os.environ["JWT_SECRET"]
```

```
## [secrets] app/config.py - 2026-01-15T11:50:00Z
- technique: grep credential names and provider prefixes; classified each hit
- scope: app/config.py (all assignments)
- result: clean
- notes: DATABASE_URL and JWT_SECRET are environment lookups with no default (:7, :9); STRIPE_PUBLISHABLE_KEY (:8) is a publishable key, public by design; git log -S JWT_SECRET shows no earlier literal
```

## Severity for this class

| What the value opens | Severity |
|---|---|
| A live production credential: cloud account, database, payment, signing key in use, deploy or registry token | critical |
| A signing or encryption key or service credential that is used only when configuration is missing (a `fallback`), or whose environment you cannot tell | high |
| A credential for a staging, test or sandbox system with real data or with a path to production | high |
| A secret written to logs or returned in errors | medium (high when the log is widely readable) |
| A test or sandbox credential with no real data | low |
| Public by design, placeholder, or revoked and stated so in the repository | info, or no finding |

Each row already says who can reach it. The table follows `<plugin_root>/references/severity-rubric.md`
section 1, which wins where they differ. This is the hunter's first severity; the verifier sets the
final one from CVSS.

## Detection patterns (grep targets)
- Assignment patterns: `password\s*[:=]`, `passwd`, `api[_-]?key`, `secret`, `token`, `access[_-]?key`,
  `client_secret`, `Authorization: Bearer <literal>`, `-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`.
- High-entropy string literals assigned to those names (not `os.environ[...]`/`process.env.*`/vault calls).
- Provider prefixes: `AKIA`/`ASIA` (AWS), `AIza` (Google), `ghp_`/`gho_`/`ghs_`/`github_pat_` (GitHub),
  `glpat-` (GitLab), `sk_live_`/`rk_live_` (Stripe), `sk-` (OpenAI-style), `xox[baprs]-` (Slack), `SG.`
  (SendGrid), `npm_` (npm), `pypi-` (PyPI), `eyJ` (JWTs and base64 JSON), `-----BEGIN`.
- Connection strings: `mongodb(\+srv)?://user:pass@`, `postgres://user:pass@`, `redis://:pass@`,
  `Data Source=...Password=`, `amqp://user:pass@`, URLs of the form `https://user:token@host`.
- Log/error sinks with secrets: `logger.*(... token/password ...)`, `print(headers)`, returning exception detail to clients.

## PoC / evidence
- The literal at `file:line` (mask the value in the report: `AKIA****`). For a live key, the "PoC" is
  demonstrating it authenticates - describe rather than actually using third-party creds without authorization.
- For log leak: show the code path where the secret enters the log/response.
- Real vs fake: correct provider prefix, length and charset; used by live config (referenced from a deploy
  or CI file, not only a test); not the vendor's documented example value (e.g. `AKIAIOSFODNN7EXAMPLE`).

## Variant hunting
- Same secret copied elsewhere: Dockerfile, compose, CI, Helm, docs, notebooks (`.ipynb` outputs), Postman
  collections, `.vscode/launch.json`, backups (`.bak`, `.orig`), mobile `strings.xml`/`Info.plist`.
- Sibling environments (staging/prod configs), other branches and tags, vendored or third-party directories.
- One leaked key implies its siblings: other keys of the same provider in the same file, and the same
  secret-loading helper being bypassed by a hardcoded fallback (`os.getenv("KEY", "literal")`, `process.env.K || "literal"`).
- Other log statements that dump the same object (`request`, `headers`, `config`, `user`).

## False-positive filters
- Placeholders/examples/test fixtures/`*.example`; obviously fake values; documented vendor sample keys.
- Values loaded from env/secret managers/vault (`os.environ`, `process.env`, AWS Secrets Manager, Vault, KMS).
  A **default literal fallback** on that lookup is still a finding if it looks real.
- Public/publishable keys meant to be client-side (Stripe publishable `pk_`, OAuth client_id, public certs,
  Firebase web `apiKey`, Maps browser keys restricted by referrer) - note, but do not rate as secrets.
- Non-secret high-entropy strings (UUIDs, checksums, hashes of public data, lockfile integrity values) - confirm
  meaning before flagging. Encrypted values (Ansible vault, sops, sealed secrets) are not plaintext leaks.

## CWE / OWASP
CWE-798/259 (hardcoded creds), CWE-312 (cleartext storage), CWE-532 (log exposure), CWE-522. OWASP
A05:2021 (Misconfiguration) / A02:2021 (Cryptographic Failures). Severity: use the table in "Severity for
this class" above.

## Chaining hints
A leaked key is often the *first* link: DB creds -> full data access; cloud key -> infra takeover; JWT
secret -> forge tokens (`auth`); CI token -> supply-chain write access; pairs with `path-traversal`/`sqli`/
`xxe` reads that surface config files.

## Detection signals (for defenders)
- **Cloud audit logs** (AWS CloudTrail, Azure sign-in/activity logs, GCP Cloud Audit Logs; need principal or
  access key id, source IP, user agent, API name): a long-lived key used from an IP/ASN or user agent never
  seen for it; first calls being identity and enumeration APIs (`GetCallerIdentity`, `List*`/`Describe*`
  sweeps across many services); activity on a key right after a repo was made public or a leak was posted.
- **Source-control and CI audit logs**: push events adding files matching secret patterns, repository
  visibility changes, secret-scanning alerts, CI jobs printing environment or fetching secrets then making
  outbound calls to unfamiliar hosts.
- **Web/proxy logs**: probes for `/.env`, `/.git/config`, `/actuator/env`, `/config.json`, `*.map`, `phpinfo`;
  a 200 with a body of secret-like content is exposure. Credentials in URLs appear in access logs.
- **Behavior-based ideas**: (1) per-credential baseline of source network and API set, alert on a new source
  combined with enumeration calls; (2) alert on any use of a credential that a scanner or rotation ticket
  flagged as exposed (honeytoken style: a decoy key that should never authenticate).
- ATT&CK: T1552 Unsecured Credentials; T1552.001 Credentials In Files; T1552.004 Private Keys; T1078.004
  Valid Accounts: Cloud Accounts (use of the leaked key); T1190 Exploit Public-Facing Application (exposed
  config endpoints).

## Mitigation
Remove secrets from code; load from env/secret manager/vault; rotate any exposed secret (and purge from
git history, but treat it as compromised regardless); never log secrets/PII (redact headers and bodies);
return generic errors to clients; keep keys server-side and prefix-scoped env vars out of client builds; use
short-lived credentials (OIDC federation in CI, instance roles); add pre-commit and CI secret scanning
(gitleaks/trufflehog) and push protection to prevent recurrence.
