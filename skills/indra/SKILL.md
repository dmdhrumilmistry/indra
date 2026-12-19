---
name: indra
description: "indra - the entry point for application-security work. Dispatcher for the indra security harness. Use when the user asks for any application-security work - 'security review', 'audit this codebase', 'pentest', 'find vulnerabilities', 'check for SQLi/XSS/IDOR/SSRF', 'generate a security report/SARIF', 'threat model', 'detection rules', 'triage these alerts', 'incident response', 'detection coverage', 'hardening plan', 'fix these findings', 'threat hunt', 'purple team', 'triage these scanner results' (a SARIF file), 'audit the dependencies', 'are we affected by CVE-...', 'check this e-mail' (an .eml file), 'triage this vulnerability report', 'access-control matrix', 'red team the agent', 'prompt injection test', or 'do everything', 'run it all', 'autopilot', 'end to end', 'secure this repo', 'handle this alert', 'start my shift'. Interprets the request and routes it to sh-autopilot (the end-to-end runner, also the default when no single skill is clear), the full sh-security-review pipeline, a single stage, or a single vulnerability-class knowledge base."
argument-hint: "[what to do - e.g. 'full security review of ./api' or 'find SQLi and IDOR in src/']"
---

# indra - Router

You pick one skill for the request and hand it over. You do not do the work yourself.

## Quick start

```
/indra secure this repo            -> sh-autopilot runs everything, end to end
/indra review PR 42                -> sh-pr-review
/indra find SQLi and IDOR in src/  -> sh-security-review src/ classes:sqli,access-control
/indra triage the alerts on web-01 -> sh-log-triage
/indra triage scans/semgrep.sarif  -> sh-scanner-triage
/indra are we affected by CVE-2026-12345 -> sh-cve-response
/indra check reported/invoice.eml  -> sh-phishing-triage
/indra red team the agent in ./bot -> sh-agent-redteam ./bot
```

## Steps

1. Read table A from the top. Take the **first** row whose words appear in the request. Words match in
   any letter case; "e-mail" also means "email". Do not skip a row because a later row looks better.
2. Build the arguments: the user's words unchanged, the target path if they gave one, and any of these
   tokens copied exactly as written: `classes:`, `stage:`, `since:`, `depth:`, `models:`, `threats:`,
   `reuse:`, `memory:`, `source:`, `config:`, `flow:`, `resume`, `dry-run`, `ask:`.
3. For a class named in free text, add `classes:<slug>` using table B.
4. Invoke that skill with those arguments. Say in one line which skill you chose.
5. No row fits, or two fit equally: invoke `sh-autopilot` with the user's words. It is the default.

## A. What the user said -> skill

| # | The request contains | Skill | Pass |
|---|---|---|---|
| 1 | a GitHub pull-request link, "PR 42", "this PR", "these changes", "before merge" | `sh-pr-review` | the link or number as given |
| 2 | "everything", "do it all", "run it all", "autopilot", "end to end", "secure this repo", "full security pass", "start my shift", "handle this alert", or nothing at all | `sh-autopilot` | the words as given |
| 3 | "incident", "compromised", "breach", "containment", "post-incident", "playbook" | `sh-incident-response` | |
| 4 | a `.sarif` file, "SARIF", "scanner results", "scanner output", "scanner findings", "scanner alerts", "scan results", "code scanning", "code-scanning", "Semgrep", "CodeQL", "Gitleaks", "findings are real" | `sh-scanner-triage` | the SARIF file or folder, then the folder of the code |
| 5 | a `.eml` file, "phishing e-mail", "suspicious e-mail", "reported e-mail" | `sh-phishing-triage` | the `.eml` path; `source:` |
| 6 | "vulnerability report", "bug bounty", "bounty", "researcher", "responsible disclosure", "coordinated disclosure", "vulnerability disclosure", "write an advisory", "write the advisory", "draft an advisory", "draft the advisory", "write a security advisory", "write the security advisory", "draft a security advisory", "draft the security advisory" | `sh-disclosure` | `triage <report file>`; with a finding id `advisory <finding id> run:<run dir>` |
| 7 | "access-control matrix", "access control matrix", "authorization matrix", "permission matrix", "permissions matrix", "authz", "who can call what", "missing auth", "missing authentication", "authorization review" | `sh-authz-matrix` | the target |
| 8 | "red team", "red-team", "redteam", "red teaming", "red-teaming", "prompt injection test", "prompt injection tests", "prompt injection testing", "test the agent for prompt injection", "test for prompt injection", "jailbreak", "jailbreaks", "jailbreak test", "agent security test" | `sh-agent-redteam` | the target; `name:` and `run:"<command>" lab` copied exactly when given |
| 9 | "Dependabot", "dependency audit", "dependency alerts", "dependency vulnerabilities", "vulnerable dependencies", "vulnerable dependency", "outdated dependencies", "outdated dependency", "audit dependencies", "audit the dependencies", "audit our dependencies", "SCA alerts", "upgrade plan", "scan deps" | `sh-dependency-audit` | the target; `advisories:<path>` |
| 10 | "are we affected", "affected by", "are we vulnerable to", "vendor advisory", "vendor-advisory", or "triage" or "investigate" directly before a CVE or GHSA id | `sh-cve-response` | the id or the advisory file, then the target folders; `source:` |
| 11 | "triage", "this alert", "these alerts", "alert on", "alerts on", "phishing alert", "investigate", "what happened on", "sweep", "review logs" | `sh-log-triage` | |
| 12 | "hunt" with no alert, "what should we hunt" | `sh-threat-hunt` | |
| 13 | "purple team", "validate detections", "attack simulation" | `sh-purple-team` | |
| 14 | "coverage", "ATT&CK matrix", "Navigator", "what are we not detecting", "detection backlog" | `sh-detection-coverage` | |
| 15 | "detection rule", "Sigma", "SIEM rule", "why didn't we alert", "tune this rule" | `sh-detection-rules` | |
| 16 | "retest", "is it fixed", "still there", "confirm the fix" | `sh-retest` | the finding id |
| 17 | "harden", "hardening", "what do we fix first", "remediation plan", "secure configuration" | `sh-hardening` | |
| 18 | a CVE or GHSA id (`CVE-2026-12345`, `GHSA-xxxx-xxxx-xxxx`), "CVE", "GHSA", "advisory", "advisories" | `sh-cve-response` | the id or the advisory file, then the target folders; `source:` |
| 19 | "dependencies", "SBOM", "CVEs" (as in "which of these CVEs matter", "are these CVEs reachable") | `sh-dependency-audit` | the target |
| 20 | "phishing", "phish" (no `.eml` file named) | `sh-phishing-triage` | it needs the message saved as `.eml`: it asks for it |
| 21 | "fix", "remediate", "patch" with a finding id, a class or "the findings" | `sh-fix` | `finding:<ids>` or `class:<slug>` |
| 22 | "threat model", "trust boundaries", "data flow diagram", "STRIDE", "what could go wrong", a design document | `sh-threat-model` | `design:<path>` for a document |
| 23 | "attack surface", "exposure", "which vulnerabilities matter" | `sh-attack-surface` | |
| 24 | "file in Jira", "GitHub issues", "Confluence", "Notion", "track these findings" | `sh-publish` | the destination |
| 25 | "what do we know about", "remember this", "knowledge graph" | `sh-memory` | |
| 26 | "re-verify", "regenerate the report", "map the codebase" | `sh-security-review` | `stage:verify`, `stage:report`, `stage:recon` |
| 27 | "what changed since <ref>", "re-review the new code" | `sh-security-review` | `since:<ref>` |
| 28 | "how is <class> detected or exploited", "explain <class>" | `sh-kb-<slug>` from table B | |
| 29 | "review", "audit", "pentest", "find vulnerabilities", "scan", a class name from table B | `sh-security-review` | the target; `classes:<slugs>` when classes were named |
| 30 | anything else about security | `sh-autopilot` | the words as given |

A pull request review (row 1) and a codebase review (row 29) are different things: a PR review covers
only the diff and can post to the PR. Never swap one for the other.

Rows 4 to 10 stand above row 11 on purpose: "triage these scanner results", "triage this vulnerability
report", "triage reported.eml" and "triage CVE-2026-12345" all contain "triage" and none of them is
log triage. Rows 18 to 20 hold the weaker words of the same skills: they count only when no row above
matched, so "write a detection rule for CVE-2026-12345" is row 15 and "hunt for phishing" is row 12.
The autopilot picks its flows with the same words in the same order (`pick_data` in
`sh-autopilot/references/flows.md`), so a request lands on the same skill either way.

## B. Class words -> slug

| Words | Slug |
|---|---|
| access control, authorization, IDOR, BOLA, privilege escalation | `access-control` |
| SQL injection, SQLi, NoSQL injection | `sqli` |
| XSS, cross-site scripting | `xss` |
| SSRF | `ssrf` |
| command injection, OS injection, template injection, SSTI, LDAP injection, eval | `injection` |
| authentication, login, session, JWT, password, MFA | `auth` |
| deserialization, pickle, unmarshal | `deserialization` |
| path traversal, LFI, RFI, arbitrary file read | `path-traversal` |
| secrets, hardcoded credentials, API keys in code | `secrets` |
| CSRF | `csrf` |
| XXE, XML external entity | `xxe` |
| open redirect | `open-redirect` |
| crypto, weak hashing, insecure random | `crypto` |
| race condition, TOCTOU | `race-conditions` |
| file upload | `file-upload` |
| prompt injection, LLM security, agent or tool abuse, MCP, RAG | `prompt-injection` (a red team or a test of an agent is table A row 8, not a class) |
| business logic, price or coupon tampering, workflow bypass | `business-logic` |
| CI/CD, GitHub Actions, pipeline, supply chain | `ci-cd` |
| misconfiguration, CORS, security headers, cookie flags, debug mode, Terraform, Kubernetes, Dockerfile | `misconfig` |
| outdated dependency, SBOM, CVEs in packages | no class: `sh-dependency-audit` (table A row 9 or 19) |
| one CVE or GHSA id, a vendor advisory | no class: `sh-cve-response` (table A row 10 or 18) |

## Rules

- This harness does static analysis. If the request is to attack a live system the user may not own,
  decline that part and offer the static review. Live testing happens only inside an indra engagement.
- A request that is not about security: say this harness is for security work and stop.
- Results of a review are under `<target>/.security-harness/<run-id>/`; of the autopilot under
  `autopilot/<run-id>/`. Point the user there. The seven skills of rows 4 to 10 write to
  `<target>/.security-harness/<run-id>/reports/scanner-triage.md`, `phishing/`, `disclosures/` (or
  `advisories/<slug>/advisory.md`), `authz/`, `redteam/`, `dependencies/` and `advisories/<id>/response.md`.
