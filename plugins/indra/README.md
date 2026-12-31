<p align="center"><img src="https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/assets/logo.svg" alt="" width="96"></p>

# indra

Multi-agent application-security review for AI coding agents. It maps a codebase,
hunts vulnerabilities against 19 per-class knowledge bases, chains findings into
escalations, verifies real impact, and writes a report.

## Install

**Claude Code**

```
/plugin marketplace add dmdhrumilmistry/indra
/plugin install indra@indra
```

**Gemini CLI**

```bash
gemini extensions install https://github.com/dmdhrumilmistry/indra
```

**opencode, or any agentskills.io-compatible agent**

```bash
git clone https://github.com/dmdhrumilmistry/indra
cd indra
indra skills install --to agents        # or: cp -R skills/* ~/.agents/skills/
```

## Use

Ask in plain language. The `indra` skill interprets the request and dispatches.

```
security review this repo
audit src/api for IDOR
check for SQL injection in the payments service
pentest this codebase and give me SARIF
review PR 42
```

## Long-term memory

With the [`indra`](https://github.com/dmdhrumilmistry/indra/tree/main/tools/indra)
CLI installed, reviews remember. Before hunting, each hunter gets what earlier runs learned
about its class (past findings, known guards, confirmed false positives). After the report,
the run's results and a few learnings are recorded as a graph of Obsidian-compatible
Markdown notes in `<target>/.security-harness/memory/`. Without indra, or with `memory:off`,
nothing changes. Ask `what do we know about SSRF here` to query it directly.

## Pull request review

`sh-pr-review` reviews one pull request instead of a whole codebase. Run it on your own
machine, on any PR you can read. It posts findings as inline comments on the PR and sets
a `security/pr-review` commit status that branch protection can enforce. Add `--dry-run`
to see the review first and post nothing.

```
review https://github.com/acme/api/pull/128   # any repo, cloned to a temp dir
review PR 42                                  # the repo you are currently in
security review this PR                       # the PR for your current branch
```

A PR fails only for what it `introduced` or `aggravated`. Findings that predate it are
reported and never block. Triage runs first with no subagents, so a PR with no security
surface costs nothing and still reports a status. Comments carry a line-number-free
fingerprint, so a re-push adds only what is new.

Re-reviews are incremental. Fingerprints already on the PR are read before any analysis,
so nothing is rediscovered and re-verified only to be discarded; a local cache re-hunts
only files whose content changed; and a base-branch merge that leaves the PR's own files
byte-identical re-stamps the previous verdict onto the new head SHA without launching
anything. Invalidation is conservative: the cache key hashes every knowledge base, so a KB
update re-scans everything rather than risk a stale "clean".

The review and the commit status are **posted by default** (`--confirm` to be asked first,
`--dry-run` to send nothing). Posting runs through `indra review post`, which does the
whole sequence or says which part failed, and never leaves the status stuck on `pending`.

`indra review metrics` records what every run cost - model, tokens, duration, cache reuse
- to append-only JSONL under your own data directory. `indra review metrics path` prints where,
`report` aggregates, `purge` deletes. Strictly local: no network code, no endpoint, and
anything token-shaped is redacted before it is written.

It writes to the pull request and the commit status only. It opens no issues and creates
nothing in any external tracker.

## Pipeline

```
recon -> threat model -> hunt (parallel, one per class with an open threat) -> chain -> verify -> report
```

| Stage | Agent | What it produces |
|---|---|---|
| Recon | `sh-recon` | `recon.md`, `codebase-map.json`: stack, SBOM, known CVEs, attack surface |
| Threat model | `sh-threat-modeler` | `threat-model.md`, `threat-model.json`, `focus-<class>.md`: data flows, trust boundaries and their controls, STRIDE threats ranked by risk, and where to hunt |
| Hunt | `sh-hunter` (xN) | `findings.jsonl`, `attempts.md`: candidate findings, one agent per class |
| Chain | `sh-chainer` | `chains.md`: multi-step escalations built from individual findings |
| Verify | `sh-verifier` | `verified.jsonl`: exploitability verdict, payload, PoC, CVSS, confidence |
| Report | `sh-reporter` | `README.md`, `findings.json`, `results.sarif`, `report.html`, `report.pdf` |

Run the threat model on its own with `threat model this repo` (`sh-threat-model`), on a design
document (`design:<file>`), or on a change (`since:<ref>`). A second review of the same code reuses
the map, and `since:<ref>` reviews only what changed, so repeat reviews cost far fewer tokens.

## Blue team

- `sh-detection-rules`: detection as code. Drafts Sigma rules for activity a SIEM missed, each with fixtures, checked with `indra detect` (lint, test, backtest on your logs). It never deploys them.
- `sh-log-triage`: triages alerts and hunts in logs. Opens with a summary, extracts and sweeps indicators, and feeds tuning notes back to the rules. Read-only.
- `sh-incident-response`: scopes an incident, builds a timeline, plans containment, eradication and recovery, drafts status updates and the post-incident review, and writes playbooks. It plans and takes no action.
- `sh-detection-coverage`: compares your rules with the ATT&CK techniques that matter, checks the logs exist, and writes a detection backlog and a Navigator layer.
- `sh-threat-hunt`: hypothesis-driven hunts in your logs, from a starter library of hunts, ending in a verdict and a line in a hunt log. Read-only.
- `sh-purple-team`: validates your detections. Plans a benign, reversible test case per ATT&CK technique, and runs test actions only inside an authorized engagement. Without one it only plans.
- `sh-hardening`: an ordered, verifiable fix plan from findings, a threat model and detection gaps, with the detection and response gaps included.

## Everyday security work

- `sh-scanner-triage`: takes the SARIF output of any scanner (Semgrep, CodeQL, Trivy, Gitleaks...), imports it with `indra review import`, and decides each result against the code: real, false positive or needs a runtime check, with duplicates merged and noisy rules named.
- `sh-dependency-audit`: lists every pinned package, looks up known vulnerabilities (`indra deps audit`, online through OSV or offline), decides with evidence which ones affect this code, and writes an upgrade plan. It changes no manifest.
- `sh-cve-response`: for one CVE, GHSA id or vendor advisory: are we affected (per target), is there a sign it was used here, what to do now and what fixes it, and a detection idea.
- `sh-phishing-triage`: static triage of a saved `.eml` (`indra ioc email`): headers, authentication results, links, attachments, a verdict from a decision table, the indicators, and drafts for the reply. It opens no link and sends nothing.
- `sh-disclosure`: triages a vulnerability report from a researcher against the code (valid, invalid, duplicate or needs-info) with a reply draft, or writes a security advisory for a fixed finding.
- `sh-authz-matrix`: one row per route: authentication, role, object ownership, state change, and the gap, each with the `file:line` that shows it. The gaps feed the access-control hunt.
- `sh-agent-redteam`: red-teams an AI agent or LLM application from its code: an inventory (model calls, tools, inputs, stores, sinks, tool servers), each attack path decided by a table as `exploitable`, `needs-test` or `blocked` with the `file:line` behind it, the control to add, and a pack of canary test cases. With `run:"<command>" lab` it runs the cases against a lab copy and counts the leaks. It sends nothing anywhere else.

## Fix and autopilot

- `sh-fix`: turns verified findings into root-cause fixes with a regression test for each, on a branch. It never commits to the default branch and never pushes.
- `sh-autopilot`: takes any security request, picks a flow (everything, review, pr, threat-model, fix, retest, harden, shift, alert, incident, rules, coverage, hunt, purple, scanner, deps, cve, phishing, disclosure, authz, redteam) and runs the other skills in order, with a check after each step, a ledger, `resume` and `dry-run`. See the [autopilot guide](../../docs/guides/autopilot.md).

Every skill ends with a Contract block (call with, needs, writes, done when, never, then). The autopilot does not read these blocks while it runs: the done-when checks in its flow data were written from them.

With the indra console, Settings > MCP & tools gives agents any third-party MCP server and read-only Wazuh, Elastic, OpenSearch, Splunk or log-file data sources; `indra siem search`, `summary`, `timeline`, `compare` and `silent` read the data sources from a terminal, `indra ioc` extracts (also as STIX) and sweeps indicators, and `indra detect` scaffolds, lints, tests, converts and backtests Sigma rules, including threshold and sequence correlation rules.

## Knowledge bases

One skill per vulnerability class, each with sources, sinks, detection queries,
payloads, false-positive filters, and remediation:

`access-control` `auth` `crypto` `csrf` `deserialization` `file-upload`
`injection` `open-redirect` `path-traversal` `race-conditions` `secrets` `sqli`
`ssrf` `xss` `xxe` `prompt-injection` `business-logic` `ci-cd` `misconfig`

Invoke one directly when you already know the class, for example
`sh-kb-sqli` or `sh-kb-ssrf`.

## Supporting tools

Graft for structural mapping, and syft/grype/trivy/osv-scanner for SBOM and CVE
data. All optional: the pipeline degrades to native search and manifest parsing
when none are installed. See `references/tooling-setup.md`.

## Scope

For code you are authorized to review. The harness reads and reasons about
source; it does not attack live systems. Findings ship with payloads and PoC
steps so a human can reproduce them in a test environment.

## License

MIT. See `LICENSE` at the repository root.
