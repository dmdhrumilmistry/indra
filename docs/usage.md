# Usage

How to ask for a review, a threat model or the whole sequence, how to control models and cost, and what a run writes.

## Usage

Ask `/indra` in plain language:

```
/indra full security review of ./api
/indra find SQLi and IDOR in src/
/indra just map this codebase        # recon only
/indra threat model this service     # trust boundaries and STRIDE threats
/indra re-review what changed since v1.2
```

Or call the pipeline directly:

```
/sh-security-review . classes:sqli,access-control,ssrf depth:deep
/sh-security-review . stage:report       # regenerate reports for the latest run
/sh-security-review . since:main         # only what changed since main (reuses the map and threat model)
/sh-threat-model .                       # a threat model on its own
/sh-threat-model . design:docs/payments.md   # threat-model a design before it is built
```

### Autopilot

Not sure which skill to use, or want the whole sequence? Give `sh-autopilot` a request in plain words.
It picks a flow, runs the other skills in order with a check after each step, and writes a report:

```
/sh-autopilot secure this repo
/sh-autopilot start my shift source:wazuh-prod
/sh-autopilot secure this repo dry-run   # print the steps, run nothing
```

It never pushes, deploys a rule or takes a response action. See the [autopilot guide](guides/autopilot.md).
Other skills write a report to a file and check it with `indra skills check <skill> <file>`.

### Everyday security work

Six skills for the recurring jobs, each with a fixed result line:

```
/sh-scanner-triage scans/ ./api              # which scanner results (SARIF) are real
/sh-dependency-audit ./api                   # which dependency alerts matter, and the upgrade plan
/sh-cve-response CVE-2026-32597 ./api        # are we affected, is it exploited here, what now
/sh-phishing-triage inbox/invoice.eml        # phishing, suspicious or benign, with the evidence
/sh-disclosure triage inbox/report.txt       # is a researcher's report valid; a reply draft
/sh-authz-matrix ./api                       # every route with its auth, role and ownership checks
/sh-agent-redteam ./bot                      # red-team an AI agent: attack paths and a test-case pack
```

A worked run of each is in [Everyday security work](guides/everyday-security-work.md). The console has
the same work under its **Security** menu ([guide](guides/console-security-pages.md)), and
[workflow templates](guides/workflows-and-automations.md) run it on a schedule, a new file or a webhook.

### Threat model and trust boundaries

Before hunting, `sh-threat-modeler` models the system from recon: actors, assets, components and data
flows, the **trust boundaries** they cross (internet to API, user to admin, tenant to tenant, app to
database, app to OS, app to third parties, LLM output to action) with the controls found at each
(`file:line`), and **STRIDE threats** on every crossing, each with a likelihood, impact, risk and status
(`open`, `mitigated`, `accepted`, `design`). It writes `threat-model.md` (with a Mermaid data flow
diagram), `threat-model.json` (shown on the run's page in the console) and a short focus brief per
class. Hunters then work the open threats only; findings link back to the threats they realise, and the
report lists open threats no finding covered and the design gaps. Run it alone with `/sh-threat-model`,
on a design document with `design:<file>`, or on a change with `since:<ref>`.

### Model & cost control

Each stage runs on a model matched to its cognitive load, so tokens are spent where discovery quality
actually depends on them and saved on mechanical work. **This is the default - no arguments needed.**

| Stage | Default model |
|---|---|
| recon | `sonnet` |
| threat | `sonnet` |
| hunt (per class) | `haiku` for pattern classes (secrets, crypto, open-redirect, csrf, misconfig) · `sonnet` for source→sink tracing (sqli, xss, ssrf, injection, path-traversal, xxe, file-upload, auth, ci-cd) · `opus` for deep-logic classes (access-control, race-conditions, deserialization, prompt-injection, business-logic) |
| chain | `opus` |
| verify | `opus` (the precision gate - kept strong) |
| report | `haiku` |

Override with the `models:` argument (passed through the router too):

```
/sh-security-review .                         # default tiered map above
/sh-security-review . models:max              # every stage + hunter on opus (max quality, max cost)
/sh-security-review . models:cheap            # aggressive downshift (trades some verify precision)
/sh-security-review . models:verify=opus,hunt=sonnet          # per-stage overrides
/sh-security-review . models:report=sonnet,hunt.pattern=sonnet  # per-hunter-tier override
```

Stages: `setup, recon, threat, hunt, chain, verify, report`. Models: `opus, sonnet, haiku, inherit`. For `hunt`,
a bare model flattens all hunters to it; `hunt.pattern` / `hunt.trace` / `hunt.logic` target one tier.

Other token savers are built in:

- **Recon is reused** when the code has not changed since the last run (`reuse:off` to map afresh).
- **Only open threats are hunted.** Classes whose every threat is mitigated are skipped, and each hunter
  starts from a short focus brief instead of the whole recon (`threats:off` to hunt everything).
- **Incremental reviews:** `since:<ref>` models and hunts only what changed.
- Hunters query the Graft graph and read around each hit instead of whole files, skip probes already in
  the attempts ledger, and agents pass each other file paths, never file contents.
- `findings.json`/SARIF are generated by a deterministic script rather than the model.

### Output

Everything lands under `<target>/.security-harness/<run-id>/`:

- `recon.md`, `codebase-map.json` - the map (stack, SBOM, CVEs, attack surface).
- `findings.jsonl` → `chains.md` → `verified.jsonl` - the working state (see `references/state-files.md`).
- `hits-<class>.txt` - every search hit a hunter looked at, one line each with its outcome.
- `reports/` - `README.md`, `findings.json`, `results.sarif`, `report.html`, `report.pdf` (+ `report.docx`).
  Duplicates and false positives are listed as refuted; `info` records and the hunters' hardening notes are
  in the appendix.

After every stage the review runs `indra review check <run-dir> --stage <stage>` and fixes what it
reports, at most three rounds. You can run it yourself on a finished run: `indra review check
<target>/.security-harness/<run-id>`. See [How it works](how-it-works.md#checks).

Each published finding carries a payload, a PoC, the verification verdict, CWE/OWASP ids, CVSS, and a
code-level mitigation.
