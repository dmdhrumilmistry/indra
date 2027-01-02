# The console's security pages

> **In short:** Six pages for daily security work, all by clicking.
>
> **Try it:** run `indra serve --open`, open **Automate > Autopilot**.

Six pages of the console (`indra serve --open`) are for security work: **Autopilot** under **Automate**,
**Detections**, **SOC** and **Dependencies** under **Security**, **Reports** and **Checks** under **Findings**. Each one does in the
browser what a command or a skill does in the terminal, by calling the same code, so the two always
agree.

| Page | Address | What it is for | Same as |
|---|---|---|---|
| Autopilot | `#/autopilot` | Start `sh-autopilot` from a form and follow its runs | `/sh-autopilot` |
| Detections | `#/detections` | Sigma rules as code: lint, fixtures, backtest, coverage, noise | `indra detect` |
| SOC | `#/soc` | Read-only views of your log data, indicators and e-mail analysis | `indra siem`, `indra ioc` |
| Dependencies | `#/deps` | What a target pins, known vulnerabilities, the upgrade plan | `indra deps` |
| Reports | `#/reports` | Every report the skills wrote under a target | `indra skills check` |
| Checks | `#/checks` | Run check, scanner import, CVSS, skills lint, report check | `indra review check\|import\|cvss` |

## Start

```bash
indra serve --target ~/code/my-api --open
```

A **target** is a folder given with `--target` (repeatable): pages read and write only inside one.
A **data source** is a read-only SIEM connection or log file from **Settings > MCP & tools** (see
[Blue team](blue-team.md#mcp--tools)); SOC, a backtest and some autopilot flows need one.

## Who may do what

| Role | May |
|---|---|
| Viewer | Read every page except SOC; use the CVSS calculator and indicator extraction |
| Operator | Everything a viewer may, plus: the SOC page, a backtest, an audit, an import, a new rule, saving a file, starting an agent |
| Admin | Also adopt a workflow template and turn an automation on or off |

SOC needs an operator even to read, and a backtest is operator-only although it changes nothing,
because their answers hold log data. With `indra serve --read-only` nothing is written and no agent
starts; previews, searches and calculators still work. Roles are set in
[Users and roles](users-and-roles.md).

A button that starts an agent always shows the exact prompt first and starts nothing until you
confirm.

## Autopilot

Say what you want in plain words; an agent picks the right skills, runs them in order, checks every
step and writes a report. See [autopilot](autopilot.md) for the flows and gates.

<p align="center"><img src="../../assets/screenshots/autopilot-start.png" alt="The Autopilot start form: the request, the flow it points to, and the command the agent gets" width="760"></p>

**Needs:** the indra plugin where the agent runs. Some flows need a data source or the `indra` binary
on the PATH; the form says so under the field ("This flow needs one").

Three things to try:

1. Type `secure this repo`, tick **Dry run** and start it. The run's **Plan** tab shows every step it
   would take; nothing else is written.
2. Type `start my shift`, pick a data source and start it. The page names the flow your words point to
   and the word that chose it before anything runs.
3. Open a finished run: the **Ledger** lists each step with its result and evidence, **Report** is the
   final report, and **Resume** appears when the run stopped part-way.

<p align="center"><img src="../../assets/screenshots/autopilot-run.png" alt="An autopilot run: steps done, skipped and failed, the verdict, and the ledger" width="760"></p>

## Detections

Works on a target's rules folder (default `detections`). See
[Detection as code](blue-team.md#detection-as-code-indra-detect) for the rule format and fixtures.

<p align="center"><img src="../../assets/screenshots/detections-rules.png" alt="The Detections page: rules with lint and fixture results" width="760"></p>

**Needs:** Sigma rules (`.yml`) in the folder. A backtest needs a data source.

Three things to try:

1. **Rules**: every rule with its lint result and fixture result in one pass. Open one to see the
   messages, the fixture lines that failed, and the Lucene and SPL drafts.
2. **Coverage**: type the techniques you want (`T1059.001, T1110`) and **Check**; download the
   Navigator layer for the ATT&CK Navigator.
3. **Noise**: paste events or pick a `.jsonl` sample in the folder to see how often each rule would
   fire. **New rule** scaffolds a rule and its fixtures; **Draft with an agent** starts
   `sh-detection-rules` after showing the prompt.

<p align="center"><img src="../../assets/screenshots/detections-coverage.png" alt="ATT&CK coverage by tactic" width="760"></p>

## SOC

Read-only views of a data source: nothing here changes the SIEM or takes a response action.

<p align="center"><img src="../../assets/screenshots/soc-summary.png" alt="The SOC page: events per hour, by rule and by host, noisy rules flagged" width="760"></p>

**Needs:** a data source, and the Operator role. The Indicators and E-mail tabs work without a source
(a sweep needs one).

Three things to try:

1. **Summary** for the last 24 hours: events by rule, host, technique and hour, with noisy rules
   flagged. **What changed** compares with a baseline and lists hosts that went silent.
2. **Timeline** for one host, or around a moment. Click a host in the summary to get there.
3. **E-mail**: drop an `.eml` file to see its authentication results, links with their real targets,
   attachments by hash and signals; **Triage with an agent** saves it under `phishing/inbox/` of the
   target and starts `sh-phishing-triage`. **Indicators** extracts indicators from pasted text, exports them (CSV,
   JSON, STIX) and sweeps the source for them.

Text from logs and e-mails is shown as text, with terminal control sequences removed and links
defanged.

## Dependencies

<p align="center"><img src="../../assets/screenshots/deps-upgrade-plan.png" alt="The Dependencies page: known vulnerabilities and the upgrade plan" width="760"></p>

**Needs:** a lock file or manifest in the target (`package-lock.json`, `requirements.txt`, `go.mod`,
`Cargo.lock` and so on). The online check needs network access to `api.osv.dev`.

Three things to try:

1. **Inventory**: every pinned package, with direct and dev marked.
2. **Check for known vulnerabilities**. Online sends only package names and versions to
   `api.osv.dev`, and the page says how many before you click. Offline reads OSV files from a folder
   inside the target and makes no network call.
3. **Upgrade plan**: for each vulnerable package, the smallest version that clears every advisory
   listed for it, and what stays uncleared. Download it, or **Audit with an agent** to have
   `sh-dependency-audit` decide which ones actually affect the code.

## Reports

Per target, every report the skills write: `triage/`, `hunts/`, `incidents/`, `playbooks/`,
`hardening/`, `fixes/`, `purple/`, `detections/coverage/`, `dependencies/`, `advisories/`,
`phishing/`, `disclosures/`, `authz/`, `redteam/` (agent red team), and the `REPORT.md` and `HANDOVER.md` of autopilot runs. The
reports of a security review run stay under `.security-harness/run-*/reports/`: open those on the
Review runs page.

**Needs:** a target in which a skill has written something.

<p align="center"><img src="../../assets/screenshots/reports-list.png" alt="The Reports page: kind chips with counts, the kind and verdict filters, and one row per report with its verdict and check" width="760"></p>

Three things to try:

1. Narrow the list: the chips above the table are the kinds with their counts, **Kind** and
   **Verdict** are menus (verdicts: Needs action, Look closer, Fine, No verdict, Fails its check),
   the filter box matches the title, path or verdict word (type `phishing` for the e-mails judged
   so), and **Clear filters** resets all of them. Click a column heading (Date, Kind, Report,
   Verdict, Check, Size) to sort.
2. Look at the **Check** column: whether the report passes its skill's `output-check` rules, how
   many fail, or "no rules" when its skill declares none for it. It is the same check as
   `indra skills check <skill> <file>`.
3. Open a report (click its row). The page has the verdict, the check result and the Markdown
   rendered safely (a model wrote it, so it is treated as text and its links are shown, not
   opened). **Source** switches to the raw text, **Download** saves it, a report with companion
   files (an assessment and its reply draft) has a tab for each, and **Check against another
   skill** opens **Checks > Check a report** with this report already chosen.

<p align="center"><img src="../../assets/screenshots/reports-open.png" alt="One report opened: its verdict, output check and rendered text, with Download and Check against another skill" width="760"></p>

A report has an address, `#/reports/open/<target number>/<path inside the target, URL-encoded>`, so
a link from an autopilot run's ledger opens it here.

## Checks

Mechanical checks, no model involved.

<p align="center"><img src="../../assets/screenshots/checks-cvss.png" alt="The CVSS calculator" width="760"></p>

**Needs:** nothing for the calculator and indicators; a review run for the run check; SARIF files for
an import.

Three things to try:

1. **Review run check**: pick a run to get a chip per stage and each problem with the fix it names.
   The same check is a **Checks** panel on every run's page, with the CVSS of each finding recomputed
   from its vector.
2. **Import scanner results**: add SARIF files and pick a target. The new run opens, and **Triage
   with an agent** starts `sh-scanner-triage`.
3. **CVSS calculator**: pick the eight base metrics, or paste a vector, and copy the result.
   **Skills** shows the lint result of every skill and its output rules; **Check a report** applies a
   skill's rules to a report file under the target.

<p align="center"><img src="../../assets/screenshots/checks-run-panel.png" alt="The Checks panel on a run page: two errors in the Verify stage" width="760"></p>

## Workflows: templates and automations

The **Workflows** page has three tabs: **Workflows** (the list, with Run), **Templates** and
**Automations**.

<p align="center"><img src="../../assets/screenshots/workflows-templates.png" alt="The Templates tab: workflow templates by category, with what each starts on, costs and needs" width="760"></p>

**Templates** is a gallery by category. Each card says how the workflow starts, its budget per run,
what it needs and what it asks for, with **Use this template** and **View TOML**. Using one asks for
a name, where to save it (indra.toml, or a repository's `.indra/workflows/`) and, for a template that
starts by itself, whether to turn it on now (off by default). **Automations** lists every workflow
with a schedule or a trigger: a switch, the schedule or trigger in words, last fired, next due, runs
this hour and the last run. See [Workflows and automations](workflows-and-automations.md).

<p align="center"><img src="../../assets/screenshots/workflows-automation.png" alt="The Automations tab: a workflow that starts by itself, with its switch, trigger, last run and budget" width="760"></p>

A viewer or operator sees both tabs with the buttons and switches disabled and the reason beside
them ("Only an admin can do this."); under `--read-only` they are disabled for everyone.

## What the pages will not do

- No page deploys a rule, changes a SIEM, blocks an address, sends a reply or pushes code.
- A path typed in the browser is never used as it is: files are read and written only inside a
  target, in the folders the skills use.
- Everything a log, an e-mail, a scanner or a model wrote is shown as text, never as HTML.
- Every call carries the console's token or your session, and the console answers on this machine
  only unless you set it up otherwise.

## API

| Calls | Page | Notes |
|---|---|---|
| `GET /api/autopilot/flows\|runs\|run` | Autopilot | read-only; the agent starts through `POST /api/procs` |
| `GET /api/detect/rules\|rule\|coverage\|noise`, `POST /api/detect/backtest\|noise\|new` | Detections | `?target=&folder=` |
| `GET /api/soc/summary\|compare\|silent\|timeline\|search`, `POST /api/soc/ioc/extract\|export\|sweep`, `POST /api/soc/email` | SOC | operators only |
| `GET /api/deps/list`, `GET\|POST /api/deps/audit`, `POST /api/deps/save` | Dependencies | |
| `GET /api/checks/run\|skills\|reports\|report`, `POST /api/checks/import\|cvss\|ioc` | Checks | |
| `GET /api/workflow-templates[/{id}]`, `POST /api/workflow-templates/{id}/adopt`, `GET /api/automations`, `POST /api/automations/{name}` | Workflows | changes need an admin |
