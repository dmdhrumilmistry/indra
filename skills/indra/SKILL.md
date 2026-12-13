---
name: indra
description: "indra - the entry point for application-security work. Dispatcher for the indra security harness. Use when the user asks for any application-security work - 'security review', 'audit this codebase', 'pentest', 'find vulnerabilities', 'check for SQLi/XSS/IDOR/SSRF', 'generate a security report/SARIF', 'threat model', 'detection rules', 'triage these alerts', 'incident response', 'detection coverage', 'hardening plan', 'fix these findings', 'threat hunt', 'purple team', or 'do everything', 'run it all', 'autopilot', 'end to end', 'secure this repo', 'handle this alert', 'start my shift'. Interprets the request and routes it to sh-autopilot (the end-to-end runner, also the default when no single skill is clear), the full sh-security-review pipeline, a single stage, or a single vulnerability-class knowledge base."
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
```

## Steps

1. Read table A from the top. Take the **first** row whose words appear in the request.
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
| 4 | "triage", "this alert", "these alerts", "investigate", "what happened on", "sweep", "review logs" | `sh-log-triage` | |
| 5 | "hunt" with no alert, "what should we hunt" | `sh-threat-hunt` | |
| 6 | "purple team", "validate detections", "attack simulation" | `sh-purple-team` | |
| 7 | "coverage", "ATT&CK matrix", "Navigator", "what are we not detecting", "detection backlog" | `sh-detection-coverage` | |
| 8 | "detection rule", "Sigma", "SIEM rule", "why didn't we alert", "tune this rule" | `sh-detection-rules` | |
| 9 | "retest", "is it fixed", "still there", "confirm the fix" | `sh-retest` | the finding id |
| 10 | "harden", "hardening", "what do we fix first", "remediation plan", "secure configuration" | `sh-hardening` | |
| 11 | "fix", "remediate", "patch" with a finding id, a class or "the findings" | `sh-fix` | `finding:<ids>` or `class:<slug>` |
| 12 | "threat model", "trust boundaries", "data flow diagram", "STRIDE", "what could go wrong", a design document | `sh-threat-model` | `design:<path>` for a document |
| 13 | "attack surface", "exposure", "which vulnerabilities matter", "are these CVEs reachable" | `sh-attack-surface` | |
| 14 | "file in Jira", "GitHub issues", "Confluence", "Notion", "track these findings" | `sh-publish` | the destination |
| 15 | "what do we know about", "remember this", "knowledge graph" | `sh-memory` | |
| 16 | "re-verify", "regenerate the report", "re-scan deps", "map the codebase" | `sh-security-review` | `stage:verify`, `stage:report`, `stage:recon`, `stage:recon` |
| 17 | "what changed since <ref>", "re-review the new code" | `sh-security-review` | `since:<ref>` |
| 18 | "how is <class> detected or exploited", "explain <class>" | `sh-kb-<slug>` from table B | |
| 19 | "review", "audit", "pentest", "find vulnerabilities", "scan", a class name from table B | `sh-security-review` | the target; `classes:<slugs>` when classes were named |
| 20 | anything else about security | `sh-autopilot` | the words as given |

A pull request review (row 1) and a codebase review (row 19) are different things: a PR review covers
only the diff and can post to the PR. Never swap one for the other.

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
| prompt injection, LLM security, agent or tool abuse, MCP, RAG | `prompt-injection` |
| business logic, price or coupon tampering, workflow bypass | `business-logic` |
| CI/CD, GitHub Actions, pipeline, supply chain | `ci-cd` |
| misconfiguration, CORS, security headers, cookie flags, debug mode, Terraform, Kubernetes, Dockerfile | `misconfig` |
| outdated dependency, CVE, SBOM | no class: `sh-security-review stage:recon` |

## Rules

- This harness does static analysis. If the request is to attack a live system the user may not own,
  decline that part and offer the static review. Live testing happens only inside an indra engagement.
- A request that is not about security: say this harness is for security work and stop.
- Results of a review are under `<target>/.security-harness/<run-id>/`; of the autopilot under
  `autopilot/<run-id>/`. Point the user there.
