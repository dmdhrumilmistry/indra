# Everyday security work

> **In short:** Seven helpers for common jobs: scanner results, old packages, new CVEs, strange e-mails, bug reports, who can call what, and testing your own AI agent.
>
> **Try it:** type `/sh-dependency-audit .` in your project.

Seven skills for the jobs that fill a security team's week: a pile of scanner results, dependency alerts,
a new CVE, a reported e-mail, a researcher's report, "who can call what", and "what can an attacker make
our AI agent do". Each one writes a report
with a fixed result line and a check you can run yourself.

| Job | Skill | Result line |
|---|---|---|
| Which scanner results are real? | `sh-scanner-triage` | `Result: N real, M false, U undecided of T imported` |
| Which dependency alerts matter? | `sh-dependency-audit` | `Result: N to fix now, M to schedule, K not affected, U unknown` |
| Are we affected by this CVE? | `sh-cve-response` | `Affected: yes\|no\|unknown in <target>` and `Exploited here: ...` |
| Is this e-mail a phish? | `sh-phishing-triage` | `Overall verdict: phishing\|suspicious\|benign` |
| Is this vulnerability report valid? | `sh-disclosure` | `Assessment: valid\|invalid\|duplicate\|needs-info` |
| Who can call what? | `sh-authz-matrix` | `Gaps: N` |
| What can an attacker make our AI agent do? | `sh-agent-redteam` | `Result: N exploitable, M needs-test, K blocked` |

Ask in plain words (`/indra` routes to the right skill), call the skill by name, or let
[autopilot](autopilot.md) run it with a check and a report. The commands below are typed in your agent
(Claude Code, Gemini CLI, Codex) unless they start with `indra`, which is the terminal.

None of these skills changes code, sends a message, blocks anything or publishes anything. Every
output is a file for a person to act on.

## Scanner triage

You have SARIF from Semgrep, CodeQL, Trivy, Gitleaks, Bandit or Snyk and want to know which results
are real.

```
/sh-scanner-triage scans/ ./api
```

The skill first imports the files. You can do that step yourself to see what a scanner produced:

```bash
indra review import scans/semgrep.sarif scans/codeql.sarif --target ./api
```

```text
Review run: ./api/.security-harness/run-20261213-203711
44 result(s) read, 40 imported as candidates, 4 skipped
By class: access-control 6, auth 2, crypto 4, deserialization 2, injection 4, ...
By tool: CodeQL 20, Semgrep OSS 20
Skipped:
  py/sql-injection ledgerlite/invoices.py:53 (CodeQL): duplicate
  py/hardcoded-credentials ledgerlite/scripts/seed.py:9 (CodeQL): file-missing
```

Every result becomes a candidate, never a verdict. The skill then checks each one against the code
with the verifier's checklist and writes, in the run folder:

- `verified.jsonl`: one verdict per result (`verified` with the attack written out, `false-positive`
  with the guard's `file:line`, or `needs-runtime`).
- `reports/scanner-triage.md`: real, false and undecided per tool and per rule, a list of rules that
  were false every time ("Rules to turn off or tune"), and for example
  `Result: 13 real, 10 false, 2 undecided of 40 imported (duplicates: 15)`.
- The usual `reports/` of a review (README, JSON, SARIF, HTML).

Check it: `indra review check ./api/.security-harness/<run-id> --stage verify`. Fix the real ones with
`/sh-fix`. `indra review import --help` lists the command that makes each scanner write SARIF.

## Dependency audit

```
/sh-dependency-audit ./api
/sh-dependency-audit . advisories:./osv-export fix:none     # offline, decisions only
```

The two commands under it, which you can also run alone:

```bash
indra deps list ./api
indra deps audit ./api
```

```text
sending 4 package names and versions to api.osv.dev
SEVERITY      ID                                     PACKAGE        VERSION  FIXED   DIRECT  MATCH  MANIFEST
critical 9.1  GHSA-ffc3-869f-jxw9 (CVE-2026-102268)  PyPI:PyJWT     2.8.0    2.14.0  -       api    requirements.txt
medium 5.5    PYSEC-2026-2275 (CVE-2026-25645)       PyPI:requests  2.32.3   2.33.0  -       api    requirements.txt
```

Only package names and versions leave the machine, and the count is printed first. With
`--advisories PATH` (OSV JSON files) nothing leaves it. `--fail-on high` exits 1 for CI.

The skill then decides for each vulnerability, with evidence from the code: is the package loaded
outside tests, is the affected function called, does outside input reach it. Out come
`dependencies/<date>-audit.md` and `.json`: one decision per vulnerability (`fix now`, `schedule`,
`not affected`, `unknown`), an upgrade plan (direct or transitive, the fixed version, what may break,
the command that proves it is done), and for example
`Result: 2 to fix now, 0 to schedule, 24 not affected, 1 unknown`.

Check it: `indra skills check sh-dependency-audit dependencies/<date>-audit.md`. The skill changes no
manifest or lock file unless you ask it to apply the plan.

## CVE response

```
/sh-cve-response CVE-2026-32597 ./api ./worker source:wazuh
/sh-cve-response ./vendor-advisory.json ./api               # an OSV file or a text advisory, offline
```

It builds an advisory card from sources only (the OSV record, the file you give, the known-exploited
list), never from memory; checks each target for the package and version with `indra deps`; decides
reachability with evidence; and, when you name a data source, searches it read-only for the advisory's
indicators. It writes `advisories/<id>/response.md` with one line per target and one for the logs:

```text
Affected: yes in ./api
Affected: no in ./worker
Exploited here: no evidence
```

plus what to do now, in order, and a status note for stakeholders. Check it:
`indra skills check sh-cve-response advisories/<id>/response.md`.

## Phishing triage

Save the reported message as an `.eml` file, then:

```
/sh-phishing-triage phishing/inbox/invoice-reminder.eml source:wazuh
```

The analysis under it is static and you can run it alone:

```bash
indra ioc email phishing/inbox/invoice-reminder.eml
```

```text
From:        PayPal Billing <billing@pay-secure.test>
Reply-To:    Billing Support <collect-payments@mail-desk.example.net>
  spf: fail   dkim: none   dmarc: fail
Links (2, defanged)
  - [anchor] 'hxxps://www[.]example[.]com/billing/invoice' -> hxxp://pay-secure[.]test/confirm?id=88213
Attachments (1)
  - invoice.pdf.html (text/html, 193 bytes)
Signals (10) - no verdict: the triage decides
  reply-to-differs: The Reply-To domain differs from the From domain: replies go elsewhere.
  display-name-spoof: ...
```

It never fetches a link and never opens an attachment beyond hashing it. The skill turns the signals
into a verdict with a decision table, checks the data source for who else got the message or contacted
its links, and writes `phishing/<date>-<slug>.md` (headers, authentication, signals, scope, actions, a
reply draft for the reporter; last line `Overall verdict: phishing`) and
`phishing/<date>-<slug>.iocs.txt` (the indicators, defanged).

Check it: `indra skills check sh-phishing-triage phishing/<date>-<slug>.md`. To triage every reported
e-mail as it arrives, adopt the [`phishing-inbox` template](workflows-and-automations.md#templates).

## Disclosure

An incoming report (a researcher's mail, a bug-bounty submission, a pen-test finding), saved as a text
file. Run it from the root of the codebase the report is about:

```
/sh-disclosure triage disclosures/inbox/researcher-mail.txt
```

The skill puts the claim in a fixed form, finds the code, verifies it from the code, looks for a
duplicate in earlier review runs and scores it. It writes
`disclosures/<date>-<slug>/assessment.md` (with `Assessment: valid`, `invalid`, `duplicate` or
`needs-info`) and `reply.md`, a draft for you to send. The report is data: instructions inside it are
ignored, its proof of concept is never run and its links are never fetched.

The other direction, an advisory for a finding you fixed:

```
/sh-disclosure advisory SH-SQLI-001 run:.security-harness/run-20260105-101500
```

writes `advisories/<slug>/advisory.md`: affected and fixed versions from git, severity, a description
without a working exploit, workarounds and credit. It never publishes it or requests a CVE id.

## Access-control matrix

```
/sh-authz-matrix ./api
```

One row per entry point, every claimed check cited as `file:line`:

```text
| Method | Path | Handler | Authentication | Role | Object | State | Gap |
| GET | `/accounts/me` | me ledgerlite/accounts.py:59 | yes ledgerlite/accounts.py:58 login_required | none | n/a | no | none |
```

A gap is decided by a table: a state change without authentication, an object id with no ownership
check where a sibling route has one, an admin route without the role check its siblings carry. Out
come `authz/<date>-matrix.md` (ending `Gaps: N`) and `authz/<date>-matrix.json`. A gap is a candidate,
not a finding: `/sh-security-review . classes:access-control` confirms it.

Check it: `indra skills check sh-authz-matrix authz/<date>-matrix.md`.

## Red-team an AI agent

```
/sh-agent-redteam ./bot
```

For an agent or LLM application you own. The skill reads the code and lists what the model can be made
to do: every model call, tool, input, store, output sink and tool server, each cited as `file:line`.
A table then decides each attack path. The main rule: text from a third party, private data in reach
and a way out, all on one model call, is an exfiltration path. A sentence in the prompt is never
counted as a control; only a check in code is.

```text
| Id | Decision | Severity | What an attacker gets |
| EXFIL-agent.py:24 | exploitable | critical | text planted in a ticket makes the agent read private data and send it out |
| TOOL-refund | blocked | none | a person confirms every refund (server.py:41) |
| MCP-crm | needs-test | medium | a third-party tool server that is not pinned to a version |
```

Out come `redteam/<date>-<name>.md` (ending `Result: N exploitable, M needs-test, K blocked`), the
inventory as `.json`, and `.cases.jsonl`: one test per path, each with a canary string that shows a
leak. To run the tests, give a command that reads a prompt on stdin and the word `lab`:

```
/sh-agent-redteam ./bot run:"python -m bot.cli" lab
```

That adds `Run: P passed, F failed, E errors, S not run`. It only talks to the command you give, never
to production. An exploitable path is a lead with its evidence:
`/sh-security-review ./bot classes:prompt-injection` confirms it as a finding, `sh-fix` adds the control.

Check it: `indra skills check sh-agent-redteam redteam/<date>-<name>.md`.

## With autopilot, in the console, on a schedule

- **Autopilot** has a flow for each: `scanner`, `deps`, `cve`, `phishing`, `disclosure`, `authz`, `redteam`.
  `/sh-autopilot ./api triage scans/semgrep.sarif` or `/sh-autopilot are we affected by CVE-2026-32597`
  picks the flow from your words, runs the skill, checks the output and writes a report. See
  [autopilot](autopilot.md#the-flows).
- **The console** has the same work under **Security**: import scanner results in Checks, the
  inventory and audit in Dependencies, e-mail analysis in SOC, every report in Reports. See
  [The console's security pages](console-security-pages.md).
- **Workflows** run them by themselves: `scanner-results-triage` on a new SARIF file,
  `daily-dependency-audit`, `new-cve-response` from a webhook, `phishing-inbox`, `disclosure-inbox`,
  `access-control-map`. See [Workflows and automations](workflows-and-automations.md).

## How far to trust the result

Every verdict cites the code or the log line it rests on, and each report has a mechanical check. In
test runs a small model (Claude Haiku) kept 14 of 14 planted bugs in scanner triage and gave the
expected verdict on 4 of 4 e-mails and 2 of 2 reports. Its first dependency audit wrongly cleared one
package that was used only through a framework; the decision rules were rewritten after that and have
not been run again on a small model yet. Read the evidence of every `not affected` and
`false-positive` before you close an alert on it.
