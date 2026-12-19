# How it works

The review pipeline stage by stage, what the repository contains, the vulnerability classes, and how to add one.

## How it works

1. **Setup** - probe available tools, define scope, create the run directory.
2. **Recon** (`sh-recon`) - build the Graft graph; detect stack/versions; SBOM + CVEs; enumerate entry
   points, trust boundaries, and dangerous sinks.
3. **Threat model** (`sh-threat-modeler`) - data flows, trust boundaries and their controls, STRIDE threats
   ranked by risk, and a hunt plan with a focus brief per class (skipped with `threats:off`).
4. **Hunt** (`sh-hunter` ×N, parallel) - one hunter per class with an open threat loads its `sh-kb-*` knowledge base,
   traces attacker input from source to sink, and records candidates. It writes every search hit to
   `hits-<class>.txt` and gives each hit one outcome: a finding, guarded, not reachable, unsure, or another
   class's. A hit that is guarded but worth fixing becomes a hardening note in its ledger block. A
   class-ownership table and a search-before-filing step mean one root cause is filed once, by the class
   that owns it. A shared **attempts ledger** stops agents from repeating each other's probes.
   With `indra` available, the orchestrator first recalls each class's past findings, guards and
   false positives from long-term memory and hands them to that hunter.
5. **Chain** (`sh-chainer`) - compose findings into higher-severity attack paths.
6. **Verify** (`sh-verifier`) - work through a checklist for each candidate: refute first, then confirm
   exploitability from evidence, build a PoC, score it with `indra review cvss`, and cut false
   positives. Records of one root cause are marked as duplicates of the one it keeps.
7. **Report** (`sh-reporter`) - generate `findings.json` and `results.sarif` with one script, write
   `README.md` from a template and render `report.html`. Duplicates and false positives are listed as
   refuted, and `info` records and the hunters' hardening notes go in an appendix.
8. **Remember** (optional, `sh-memory`) - record verified findings, false positives and a few
   learnings into the long-term memory graph for the next run.

Subagents share nothing but files; the contract is in `plugins/indra/references/state-files.md`. A whole
miniature run, every file filled in, is in `plugins/indra/references/worked-example.md`.

### Checks

Each stage is followed by `indra review check "<run_dir>" --stage <stage>`. It prints one line per
problem and names the file, the record and the field. The orchestrator sends the errors back to the agent
of that stage, at most three rounds, then follows the stage table (stop, or continue without that output)
and lists what still fails in the report.

| Stage | What it verifies |
|---|---|
| setup | `scope.json` and `capabilities.json` parse and have their fields |
| recon | the map parses; entry points and sinks have their fields; cited files and lines exist |
| threat | `threat-model.json` parses and has its keys; focus briefs are not empty |
| hunt | each finding has its fields and a valid id; the cited file and line exist; `evidence` quotes the cited file and sits within 3 lines of the cited line (the error names the right line); every class has a ledger block; every hit in `hits-<class>.txt` has an outcome |
| chain | `chains.md` names only ids that exist |
| verify | every candidate has a status and a verdict with a rationale; verified and needs-runtime records have CVSS, PoC and mitigation; a false positive names its guard, or starts with `duplicate of`; duplicates left unmarked give a warning |
| report | `README.md` names every published id; `findings.json` and `results.sarif` parse; `report.html` exists |

The check does not judge the threat model against the code: it checks its shape, not whether the trust
boundaries are right. Without `indra` on the PATH each agent walks a short manual checklist instead.
Skills that write other files check them with `indra skills check`; see
[Writing skills](guides/writing-skills.md).

## What's inside

```
indra/                           # this repository: a plugin marketplace + the indra CLI
├── plugins/indra/               # the indra plugin
│   ├── skills/
│   │   ├── indra                # /indra - the entry point, routes any appsec request
│   │   ├── sh-autopilot         # one request in: picks a flow and runs the other skills in order
│   │   ├── sh-security-review   # the pipeline orchestrator (stages 0-6)
│   │   ├── sh-pr-review         # review one pull request, post inline comments
│   │   ├── sh-threat-model      # threat model: data flows, trust boundaries, STRIDE threats
│   │   ├── sh-detection-rules   # blue team: Sigma rules as code, tested and backtested
│   │   ├── sh-log-triage        # blue team: alert triage and threat hunting, read-only
│   │   ├── sh-incident-response # blue team: scope, timeline, containment plan, playbooks
│   │   ├── sh-detection-coverage # blue team: ATT&CK coverage, detection backlog, Navigator layer
│   │   ├── sh-threat-hunt       # blue team: hypothesis-driven hunts in logs, with a hunt log
│   │   ├── sh-purple-team       # blue team: validate detections; tests only inside an engagement
│   │   ├── sh-hardening         # blue team: an ordered, verifiable fix plan
│   │   ├── sh-attack-surface    # what an attacker can reach; which CVEs and findings actually impact
│   │   ├── sh-fix               # verified findings to root-cause fixes with regression tests, on a branch
│   │   ├── sh-retest            # is a finding still there: reproducible, fixed or cannot confirm
│   │   ├── sh-scanner-triage    # scanner results (SARIF): a verdict with evidence for each one
│   │   ├── sh-dependency-audit  # known vulnerabilities: affected or not, and an upgrade plan
│   │   ├── sh-cve-response      # one CVE: affected, reachable, exploited here, what to do
│   │   ├── sh-phishing-triage   # one reported e-mail: verdict, indicators, reply draft
│   │   ├── sh-disclosure        # incoming vulnerability reports and outgoing advisories
│   │   ├── sh-authz-matrix      # every route with its auth, role and ownership checks
│   │   ├── sh-agent-redteam     # an AI agent's attack paths and a canary test-case pack
│   │   ├── sh-memory            # long-term graph memory across runs
│   │   ├── sh-publish           # findings to Jira, Confluence, GitHub issues, Notion
│   │   └── sh-kb-*  (19)        # per-vulnerability-class knowledge bases
│   ├── agents/
│   │   ├── sh-recon             # map: code graph, stack, SBOM/CVE, attack surface
│   │   ├── sh-threat-modeler    # model: trust boundaries, controls, ranked threats, hunt plan
│   │   ├── sh-hunter            # find: source-to-sink hunting, one per class, in parallel
│   │   ├── sh-chainer           # escalate: combine findings into attack chains
│   │   ├── sh-verifier          # confirm: refute first, then prove impact with a PoC
│   │   └── sh-reporter          # deliver: README/JSON/SARIF/HTML/PDF/doc
│   └── references/              # shared contracts (finding schema, SARIF map, rubrics)
├── tools/indra/                 # the indra CLI (Rust): graph memory + agent web console
├── site/                        # the project website (GitHub Pages)
└── assets/                      # logo, banner and screenshots
```

### Vulnerability classes covered (the `sh-kb-*` skills)

access-control (IDOR/BOLA/priv-esc) &middot; sqli &middot; xss &middot; ssrf &middot; injection (cmd/code/SSTI/LDAP) &middot;
auth (session/JWT) &middot; deserialization &middot; path-traversal (LFI/RFI) &middot; secrets &middot; csrf &middot; xxe &middot;
open-redirect &middot; crypto &middot; race-conditions &middot; file-upload &middot; prompt-injection (LLM apps, agents, MCP) &middot;
business-logic &middot; ci-cd (pipelines, supply chain) &middot; misconfig (CORS, headers, IaC). Dependency CVEs and the SBOM are handled
by the recon stage.

## Extending

Add a new vulnerability class by creating `plugins/indra/skills/sh-kb-<class>/SKILL.md` following the
shared template (When to hunt · Procedure · Finding or not · Worked example with a safe near-twin ·
Severity for this class · Sources · Sinks · Payloads/PoC · Variant hunting · False-positive filters ·
CWE/OWASP · Chaining hints · Detection signals · Mitigation), then add its slug to the `class` enum in
`references/finding-schema.json`, the ownership table in `agents/sh-hunter.md` and the routing table in
`skills/indra/SKILL.md`. Run `indra skills lint` and `indra skills sync`. The rules are in
[Writing skills](guides/writing-skills.md).

## Roadmap

- ~~Codex / Cursor mirror wiring.~~
  ✅ Shipped: `AGENTS.md`, a Gemini CLI extension, and `indra skills install`
  for `.agents/skills` and opencode. See [`docs/DISTRIBUTION.md`](DISTRIBUTION.md).
- ~~Optional live-fetch augmentation of knowledge bases (PortSwigger/OWASP/CWE) on top of curated references.~~
  ✅ Shipped as the scheduled knowledge-base updater above.
- Optional DAST bridge for runtime confirmation of `needs-runtime` findings.
