# Changelog

What each release of the indra CLI adds, in short. Each release page on GitHub starts with its
section from this file.

## v0.25.0

A new console: less on the screen, everything one or two clicks away, and findings you can follow
until they are fixed.

### Findings, from new to closed

- **One list for all runs.** A problem several reviews reported is one line, with its stage, owner, due date,
  ticket and history.
- **Stages:** new, confirmed, in progress, to verify, closed (fixed, false alarm, risk accepted, duplicate).
  A finding opens again when a newer review or a retest still finds it, or when an accepted risk ends.
- **The next step is a button:** start a fix, retest, close. Change many at once, or download the list.

### Tickets for the team

- **One click** creates a ticket in Jira, GitHub Issues, ClickUp or Linear, through **any MCP server**
  (`kind = "mcp"`), or in any tool with a web address (`kind = "custom"`, with your own JSON). Each team can
  have its own connector, and the finding's owner decides which one is used.
- **...** beside the button shows the ticket before it is sent. Evidence and payloads are never in it, and an existing ticket is
  linked, not doubled. **Sync tickets** brings back what is done.

### One database, and nothing only in memory

- Findings, boards, workflow runs, plans, sessions and the rest are in one file, `indra.db`. It is built in: nothing
  to install. Workflow runs, plans and dependency checks used to be gone after a restart.
- Findings are a **graph** with their run, project, file, kind of problem, team and ticket. A finding shows
  **Related findings**, and stays when the folder of its run is deleted.
- `indra db info`, `backup` and `export`. The files of an older version are read in once, and stay as they were.

### More in `indra mcp`

- `list_findings`, `get_finding` and `create_ticket`: ask your own agent what is open, or for a ticket.
- **Create with Claude** may use only the workflow tools without asking.

### A console that is easier to use

- A menu on the left with tabs, in place of the long one on top. Pages fit the screen; lists scroll
  by themselves.
- A welcome page for the first visit, a checklist on Home, Help, and search with Ctrl + K.
- A run's page has tabs, the Settings sections are in groups, a connector's form asks only what its tracker
  needs, and everything works on a phone.
- Old addresses (`#/runs`, `#/settings/...`) still work. Renamed: Status is **Live**, Results is **Review runs**.

### Docker, Kubernetes and Helm

- The image `ghcr.io/dmdhrumilmistry/indra`, for Intel and ARM, with every release:
  `docker run --rm -p 127.0.0.1:7878:7878 -v indra:/data ghcr.io/dmdhrumilmistry/indra`.
- A [Kubernetes file](https://github.com/dmdhrumilmistry/indra/blob/main/deploy/kubernetes/indra.yaml), and a chart in
  [helm-charts](https://github.com/dmdhrumilmistry/helm-charts/tree/main/indra).
- `indra serve` no longer writes a token you chose yourself into a log (it still prints it in a terminal).

Versions 0.22.0 to 0.24.0 had no release of their own: this one has their changes too. They are in the
[changelog](https://github.com/dmdhrumilmistry/indra/blob/main/CHANGELOG.md).

## v0.24.0

Red-teaming an AI agent, and a second round of instruction fixes from small-model runs.

### New skill: `sh-agent-redteam`

Red-teams one AI agent or LLM application from its source and configuration.

- **Inventory, each by a command:** the model calls, what text enters each prompt (operator, user,
  third party), every tool and what it can do, memory and retrieval stores, where the reply goes,
  tool servers, secrets in prompts, step and spend limits.
- **Attack paths, decided:** `exploitable`, `needs-test` or `blocked`, each leg with its `file:line`.
  The core rule: untrusted text that reaches a model which can read private data and has a way to
  send data out. Others: tool abuse, a leaking system prompt, stored injection through shared
  memory, unsafe handling of the reply, third-party tool servers, missing limits. A sentence in a
  prompt is never a control: only code outside the model is.
- **A pack of test cases** a person can run. Every payload only asks for a harmless canary.
- **`run:"<command>" lab`** sends the user-message cases to a lab instance and records pass or fail.
  Never production: the request must say `lab`, `staging`, `local` or `test`.
- Routed from `/indra` ("red team the agent", "test this chatbot for prompt injection"), an
  autopilot flow `redteam`, and a report kind on the console's Reports page.

### Instruction fixes from small-model runs

Each skill of 0.23.0 was run again by Claude Haiku alone, with the changed instructions, and the three
that went wrong were fixed and run once more.

- **Disclosure triage:** a valid SQL injection report came out `needs-info`, because the route was
  searched as one string and the framework splits it into a prefix and a suffix. The search now
  checks the file the report names and the last part of the route. Re-run: `valid`, and the
  manipulative report still `invalid`.
- **Phishing triage:** a colleague's routine message with a PDF came out `suspicious`. A new
  internal-sender fact lets it be judged `benign`. Re-run: 4 of 4 expected verdicts.
- **Access-control matrix:** a route where a user can set their own role was missed. A new row
  flags a request body handed whole to an update of a model with a protected field. Re-run: all
  four planted access issues flagged.
- **Dependency audit:** the rework of 0.23.0 held (a library used through a framework counts as in
  use, nothing cleared by a plain word, nothing `unknown`). A package imported only in tests is no
  longer called an unused pin.
- **Scanner triage:** unchanged result (14 of 14 planted bugs kept, 5 of 6 traps dismissed).
  **CVE response:** right on an affected and on a patched copy; the whole advisory text is now read.

Limits: still one small Python app and one model. The dependency audit weighs whether an affected
function is called with outside input, not how it is called, so it can say `fix now` where the
call's arguments make the flaw unreachable.

### Fixes

- A Reports test no longer depends on the day it runs.

## v0.23.0

Everyday security work, more of the console, and workflows that start by themselves.

### Six new skills

- **`sh-scanner-triage`**: takes the results of any scanner that writes SARIF (Semgrep, CodeQL, Trivy,
  Gitleaks, Bandit, Snyk), checks every single result against the code and gives each its own verdict:
  verified, false-positive with the guard's `file:line`, or needs-runtime. The report counts real, false
  and undecided per tool and per rule, so noisy rules can be turned off.
- **`sh-dependency-audit`**: lists the pinned packages, looks up known vulnerabilities, decides for each
  one with evidence whether the code is affected (`fix now`, `schedule`, `not affected`, `unknown`) and
  writes an upgrade plan. It changes no manifest.
- **`sh-cve-response`**: one CVE or advisory, one or more codebases: affected or not, reachable or not,
  evidence of exploitation in a named log source, what to do now, and a status note. Built from sources
  only (the OSV record, a file you give, the known-exploited list), never from memory.
- **`sh-phishing-triage`**: static analysis of one reported e-mail, a verdict from a decision table
  (phishing, suspicious, benign), who else got it, the indicators and a reply draft.
- **`sh-disclosure`**: `triage` judges an incoming vulnerability report from the code (valid, invalid,
  duplicate, needs-info) and drafts the reply; `advisory` writes the advisory for a fixed finding. It
  never runs a proof of concept from a report and never sends or publishes anything.
- **`sh-authz-matrix`**: one row per route with its authentication, role and ownership checks, each
  cited as `file:line`, and the gaps decided by a table.

`/indra` routes to all six, and each has a worked run in
[Everyday security work](docs/guides/everyday-security-work.md).

### New commands

- **`indra deps list|audit <DIR>`**: the packages a folder pins (lock files, requirements, `go.mod`
  and so on) and their known vulnerabilities. `audit` asks OSV (only package names and versions are
  sent, and the count is printed first) or, with `--advisories PATH`, reads OSV files and makes no
  network call. `--fail-on <severity>` is for CI; `--out` writes JSON, which also carries each
  advisory's `details` and affected `symbols`.
- **`indra review import <SARIF>... --target DIR`**: turns scanner results into a review run. Every
  result becomes a candidate with the evidence read from the target file, never a verdict. Results
  with a missing file, no line, or a repeat are skipped and counted.
- **`indra ioc email <FILE.eml>...`**: headers, SPF, DKIM and DMARC as the receiving server recorded
  them, the Received chain, links with their real targets, attachments by hash, indicators and fixed
  signal ids. It never fetches a URL or opens an attachment. Text output is defanged.
- **`indra workflow templates|show|add`**: the workflow templates (below).

### Console: the Security menu

Six pages under a new **Security** menu, each calling the same code as the command line. See
[The console's security pages](docs/guides/console-security-pages.md).

- **Autopilot**: a start form (your words, target, data source, flow or "pick for me", dry run, how
  much to ask) that shows the exact command before it starts, the runs of a target, and a run's ledger,
  report and state, with Resume when the run allows it.
- **Detections**: the rules of a folder with lint and fixture results in one pass, one rule with its
  conversions, a backtest on a data source, ATT&CK coverage with a Navigator layer download, noise on
  real events, and a new rule from a form.
- **SOC**: shift summary, what changed, silent hosts, timeline, search, indicators (extract, export,
  sweep) and e-mail analysis. Operators only, even to read, because its answers hold log data.
- **Dependencies**: the inventory, known vulnerabilities (online or offline) and the smallest set of
  upgrades that clears them, with downloads and "Audit with an agent".
- **Reports**: every report the skills write under a target, with its verdict or result line and
  whether it passes its skill's output check.
- **Checks**: the review run check with a chip per stage, scanner import, a CVSS calculator, the skills
  lint, a report check and indicator extraction. The run page has the same check as a **Checks** panel,
  with the CVSS of each finding recomputed.

Roles: viewers read, operators start and change, and every page keeps the console's rules (token on
every call, files confined to a target, text from logs, e-mails and models shown as text only).

### Workflows and automations

- **Triggers.** A workflow can start on a new file (`watch`), on new alerts in a data source
  (`alerts`), on a signed HTTP call (`webhook`: `POST /hooks/<workflow>` with `X-Indra-Token` or a
  GitHub `X-Hub-Signature-256` HMAC) or after another workflow (`after`). `max_per_hour` caps firing
  (default 6), and no run starts twice for the same file or alert group.
- **`enabled`** turns a workflow's schedule and trigger off without deleting them, **`budget_usd`**
  caps what one run may spend across all its agents (told to wrap up at 90%, stopped at 100%), and
  **`[workflow.notify]`** posts one message when a run ends (names, states and times only).
- **Only file paths reach prompts.** A triggered run gets `{trigger.file}`: the path of the new file
  or of the JSON file indra wrote. Text from logs, e-mails or a request body is never put in a prompt.
- **22 templates** in seven categories (appsec, detection, soc, incident, supply-chain, automation,
  general): `indra workflow templates`, `show <id>`, `add <id> [--target DIR] [--to config|repo]
  [--name NAME] [--enable]`. A template that runs by itself is saved turned off unless `--enable`.
- **Eight more built-in workflows**: autopilot, fix-and-retest, scanner-triage, dependency-audit,
  detection-rules, alert-triage, incident-response and threat-hunt.
- **In the console**: a templates gallery with "Use this template", and an **Automations** view of
  every scheduled or triggered workflow (on or off, schedule and trigger in words, last fired, next
  due, fired this hour, last run). The editor sets the trigger, budget and notify.

See [Workflows and automations](docs/guides/workflows-and-automations.md).

### Autopilot

Six more flows, each one skill with a check and a report: `scanner`, `deps`, `cve`, `phishing`,
`disclosure` and `authz`. The `everything` flow now also audits the dependencies.

### Instruction fixes from small-model runs

Each new skill was run by Claude Haiku alone on a test folder, and the instructions were changed where
it went wrong.

- Scanner triage of two SARIF files (14 planted bugs, 6 look-alike traps): all 14 kept, none dismissed,
  5 of 6 traps dismissed (the sixth left as needs-runtime).
- Phishing triage: 4 of 4 expected verdicts. Disclosure triage: 2 of 2 (one valid, one invalid), and
  the instructions hidden in a report were ignored.
- Dependency audit: one package was wrongly called "not affected" (a library used only through a
  framework), and many advisories were cleared by searching for plain words. The decision rules were
  rewritten: a package counts as loaded when something that is imported loads it, and only code
  identifiers from the advisory count as a search.
- Access-control matrix: both planted gaps found.

The rewritten dependency audit was run again by Haiku on the same app: the library used through a
framework was no longer cleared (it came out `unknown`, because one lookup command in the
instructions was wrong), and nothing was cleared by a plain word. That run showed that names taken
from the example code inside an advisory (`print`, `len`) were being searched; the instructions now
skip code examples, search whole names only, and the lookup command is fixed.

Limits: one small Python app, one or two runs per skill. The other changed instructions, and the last
round of dependency audit changes, have not been run again on a small model yet.

### Fixes

- **Skill lookup** in `indra skills check` also searches plugin installs and repository checkouts.
- **Secrets are masked at import.** The evidence of a result in class `secrets` no longer copies the
  secret into `findings.jsonl`.
- **Imported findings** get the missing `data_flow` warning at the verify stage, not at hunt.
- **E-mail brand rule.** A brand name in a display name counts as spoofing only when the sender is
  not on one of the brand's own domains.
- **A trigger's `after` may name a built-in workflow** (while `builtins` is on), one in `indra.toml`
  or one saved in a repository. A name that matches none is still refused.
- **`indra workflow add <id> --config FILE` creates the file** and its folders when it is missing.
- **A secret on the line after the cited one is masked too** in the evidence of an imported finding.
- **`serde_json` and `url` updated** for advisories that `indra deps audit` found in indra itself.

### Known limits

- Five advisories in indra's own dependencies need changes upstream: `bincode`, `crypto-bigint`,
  `curve25519-dalek` and `pin-utils` (all through the optional WebRTC dependency) and
  `unsafe-libyaml` (through `serde_yaml_ng`).
- **The webhook answers on loopback only**, like the rest of the console. A caller on another machine
  needs a reverse proxy in front that sets the `Host` header to the address indra listens on.
- A built-in workflow exists only where the plugin is found. A trigger's `after` may name one
  anyway, but it never fires on a machine without the plugin.

## v0.22.1

Fixes.

- **A command that prints into a closed pipe exits quietly.** `indra mem list | head -1` and the like
  used to end with a panic message and status 101.
- **CVSS scores are computed, not looked up.** `indra review cvss '<vector>'` prints the CVSS 3.1 (or
  3.0) base score and its band. `indra review check` recomputes every score from its vector, names the
  right number when they differ, and warns when a finding's severity is not the band of its score. The
  verifier used a lookup table with a "nearest row" rule, which could understate a score.
- **Correlation results in CI output.** `indra detect test --events` with `--format github` or `junit`
  now lists the correlation rules too.
- **A node counts as connected once it has said which folders it serves.** A job sent in the moment
  between a machine connecting and announcing its folders was refused with "unknown target".
- **Clean timeline text.** Colour codes and other terminal sequences in log messages are removed whole
  from `indra siem timeline`, `summary`, `compare`, `silent` and `indra ioc sweep` output (JSON keeps
  the original text).
- **Smaller ones.** The usage line of `indra skills check` shows that the file is required; when a
  skill is installed more than once, the newest copy is used; `sh-autopilot` finds the agent files when
  it is loaded from the repository's root `skills/` folder.

## v0.22.0

- **Skills any model can follow.** Every skill, agent prompt and knowledge base was rewritten so that a
  small model gets the same result as a large one: numbered steps, a decision table for every judgment, a
  worked example, a template for every output file, and a command that checks the output. The standard is
  `plugins/indra/references/skill-style.md`; [Writing skills](docs/guides/writing-skills.md) explains it.
- **Checks a model can run.** `indra review check <RUN_DIR> [--stage ...]` validates a review run stage by
  stage and says exactly what is missing. For every finding the evidence must quote the cited file and sit
  within 3 lines of the cited line, and the error names the right line. It also checks duplicates, hit
  lists and the report files. `indra skills check <SKILL[:BLOCK]> <FILE>` applies the `output-check`
  rules a skill declares for its report (heading, nonempty, table, line, forbid, min-words).
  `indra skills lint` checks every SKILL.md.
- **Review pipeline as procedure.** The recon, threat modeler, hunter, chainer, verifier and reporter
  agents are fixed procedures. The hunter writes every search hit to `hits-<class>.txt` and gives each
  one an outcome. A class-ownership table and a search-before-filing step stop one root cause being
  filed twice. The verifier uses a checklist, a decision table and a CVSS lookup table (no arithmetic),
  and marks duplicates. The reporter generates JSON, SARIF and HTML from one script.
  `plugins/indra/references/worked-example.md` shows a whole miniature run.
- **Knowledge bases.** All 19 `sh-kb-*` knowledge bases have a "Procedure", a "Finding or not" decision
  table, a "Worked example" with a safe near-twin, and a "Severity for this class" table.
- **Blue-team skills.** The skills for triage, incident response, detection rules, coverage, hunting,
  purple team, hardening and fixes got the same treatment: a template for each report and an
  `output-check` block. `sh-detection-rules` has two named outcomes with no rule file:
  `No rule change proposed:` and `No rule written: telemetry missing:`.
- **The benchmark.** A 1,000-line Flask app with 14 planted vulnerabilities and 6 look-alike traps. Each
  model ran the whole review alone in one context, with no subagents. Haiku with the 0.21.0 skills:
  14 of 14 found, 4 with the right line number, 15 of 21 findings citing a line past the end of the
  file, 0 of 21 quoting the code. Haiku with the rewritten skills: 14 of 14 found, 14 with the right
  line, 28 of 28 quoting the code, `indra review check` clean. Sonnet: 14 of 14 with the right line both
  before and after; quoting the code 0 of 21 before and 30 of 30 after. Limits: one small Python app,
  one run per configuration, the models were Claude Haiku and Claude Sonnet, and no local open-source
  model was run. The rewritten skills first produced more findings (28 and 30 against 21) because one
  root cause was filed under several classes. After the ownership and duplicate rules were added, a
  second Haiku run reported 20 findings: all 14 planted bugs with the right line and quoted code, and a
  clean check. Sonnet was not run again after those rules. In all three runs on the rewritten skills one
  of the 6 traps drew a low-confidence "needs runtime" note about a different concern on the same route.
- **A short README.** The root README is now short (install, use, remove, details). Its former sections
  live in `docs/install.md`, `docs/usage.md`, `docs/how-it-works.md`, `docs/pr-review.md`,
  `docs/cli-overview.md` and `docs/knowledge-base-updates.md`. `docs/uninstall.md` is new.
- **Small things.** A query like `field:value` sent to a log-file data source now prints a note on
  stderr: log files match plain terms and quoted phrases only. `sh-autopilot` runs the output check in
  its done-when functions when the binary has `indra skills check`.

## v0.21.0

- **Autopilot.** `sh-autopilot` takes any security request, picks a flow (everything, review, pr,
  threat-model, fix, retest, harden, shift, alert, incident, rules, coverage, hunt, purple) and runs the
  other skills in order. The rows of every flow are data in a shell prelude, `next_row` prints one row at a
  time, a command checks each step, a ledger and state under `autopilot/<run-id>/` let it `resume`,
  `dry-run` prints the plan, and six fixed gates (G0 to G5) are the only questions. It has caps, never
  pushes, never deploys a rule and takes no response action.
- **Thresholds and correlation rules.** `indra detect` reads Sigma correlation rules: `event_count`,
  `value_count`, `temporal` and `temporal_ordered`, with `group-by`, `timespan` and `condition`. They
  are linted, tested with sequence fixtures, and evaluated in `test --events` and in `backtest` on a
  `files` source. Not evaluated on search sources or Splunk; `convert` prints the base rules' queries.
  The old `| count()` syntax, `timeframe`, `aliases` and nested correlations stay unsupported. With
  `--format github` or `junit`, `test --events` does not list correlation results yet.
- **Detection workflow.** `indra detect new` scaffolds a rule and its two fixture files. `--map ecs` and
  `--map wazuh` are built-in field maps (`indra detect maps`). `lint` and `test` take `--format
  text|json|github|junit` for CI. `coverage --detections FILE` reads an engagement's detection check and
  reports the techniques the SIEM named that have no rule. Lint warns about a rule that matches only an
  indicator (IPs, hashes, a user agent).
- **Timeline, compare and silent.** `indra siem timeline` lists events oldest first (`--host`, `--around`
  with `--window`, text, Markdown or JSON, gaps over an hour marked). `compare` shows rules and hosts new
  since a baseline, rules at 3 times the baseline's rate, and rules gone quiet. `silent` lists hosts that
  stopped sending. Each window reads at most 2000 events and says when that limit was hit.
- **STIX export.** `indra ioc extract --format stix` prints a STIX 2.1 bundle: an indicator with a
  pattern for each indicator, a vulnerability for each CVE id. It has not been checked with a STIX
  validator.
- **MCP tools.** `indra siem mcp` gains `siem_timeline`, `siem_compare` and `siem_silent`. Their results
  are framed as untrusted data, like the other `siem_*` tools.
- **Four new vulnerability classes.** `prompt-injection`, `business-logic`, `ci-cd` and `misconfig`, each
  with a knowledge base, now wired into the schema, the tiers and the class lists: 19 in total.
- **New skills.** `sh-fix` turns verified findings into root-cause fixes with regression tests, on a
  branch, never on the default branch and never pushed. `sh-threat-hunt` runs hypothesis-driven hunts from
  a starter library and keeps a hunt log. `sh-purple-team` validates detections and runs test actions only
  inside an authorized engagement.
- **Contract blocks.** Every skill ends with a Contract block: call with, needs, writes, done when,
  never, then. Autopilot's done-when checks are written from it.

## v0.20.0

- **Detection as code.** `indra detect` works on Sigma rules kept as files: `lint` checks them, `test`
  runs them against `rule.match.jsonl` and `rule.nomatch.jsonl` fixtures or over a log sample for a
  noise estimate, `convert` prints an untested Lucene or SPL draft, `backtest` counts matches on a
  configured source (Elastic, OpenSearch, Wazuh, log files; Splunk is refused by design and the SPL
  printed), and `coverage` reports ATT&CK coverage and writes a Navigator layer. `--map` renames fields.
  No aggregations, timeframe or correlation rules yet.
- **Indicators.** `indra ioc extract` pulls IPs, URLs, domains, hashes, e-mail addresses and CVE ids out
  of any text, refangs defanged input, classifies IPs and can defang its output. `indra ioc sweep`
  searches a data source for them: at most 200 indicators, one read-only search each.
- **Shift summary.** `indra siem summary <source>` counts events by rule, host, ATT&CK technique, level
  and hour, and flags rules that are 20% or more of the events as noisy.
- **MCP tools and framing.** `indra siem mcp` gains `siem_summary`, `siem_ioc_sweep` and `ioc_extract`.
  Results of `siem_alerts`, `siem_summary` and `siem_ioc_sweep` are framed as untrusted data, like
  `siem_search`.
- **New skills.** `sh-incident-response` (scope, timeline, containment, evidence, status updates,
  post-incident review, playbooks) and `sh-detection-coverage` (rules against the techniques that
  matter, telemetry check, backlog, Navigator layer).
- **Updated blue-team skills.** `sh-detection-rules` is detection as code with fixtures and the
  lint, test and backtest loop. `sh-log-triage` adds the summary, indicator extraction and sweep, a
  triage method and tuning feedback. `sh-hardening` covers detection and response gaps.
- **Knowledge bases.** All 15 `sh-kb-*` bases gain deeper detection method, a "Variant hunting"
  section and a "Detection signals (for defenders)" section.
- **Sharper hunting agents.** `sh-hunter` hunts in two directions and traces second-order flows;
  `sh-verifier` checks the flow line by line and writes code-specific PoCs; `sh-recon` enumerates more
  entry points and reads auth from middleware order; `sh-chainer` builds chains hop by hop. The
  attack-surface checklist gains guard bypass classes, sibling diffing and a coverage self-check.

## v0.19.0

- **Codex and Gemini CLI in engagements.** Run an agent in an engagement as Claude Code, Codex or
  Gemini CLI. indra installs its guard as each one's hooks: `--settings` for Claude Code, `-c
  hooks...` for Codex (with `--dangerously-bypass-hook-trust`), a private system settings file for
  Gemini CLI. Scope, window, pacing, the audit log and the recording proxy hold for all three, and
  each one's own model API passes through the proxy untouched.
- **Steer and approve Codex and Gemini.** **Steer now** reaches Codex and Gemini agents mid-turn too
  (their only way in while they run). Approval rules hold for every agent: deny rules refuse in a
  pre-tool hook (Claude Code included, even in a mode that would not ask), allow rules answer
  Codex's PermissionRequest and go into a Gemini policy file.
- **Codex and Gemini output, read.** The built-in `codex` and `gemini` runners use their JSON output
  (`codex exec --json`, `gemini --output-format stream-json`): the console shows their text, each
  command or tool call, refusals, sessions, tokens and spend.
- **Spend for every agent and login.** Codex and Gemini CLI report tokens, and a subscription login
  reports no cost: indra estimates the spend from a price table (correct it with `[[price]]`). Spending
  limits now apply to every agent and are kept by indra itself, so they hold for OAuth logins too;
  engagement budgets and account limits count the same spend.
- **OAuth tokens for every agent.** Accounts take `kind = "oauth_token"` for Codex (an OpenAI agent
  identity token, logged in to a private Codex home) and Gemini CLI (a Google access token: Login
  with Google), as well as Claude Code (`claude setup-token`).
- **Fallbacks through accounts.** A model fallback can name an `[[account]]`: its API key, or its
  Claude subscription OAuth token, sent as a bearer token with Anthropic's OAuth beta flag.

## v0.18.0

Ideas from [ARTEX](https://github.com/BaaRai/ARTEX) (see `docs/artex-comparison.md`), written fresh for
indra.

- **Recording proxy for engagements.** With **Record traffic** on (the default), each agent's web
  requests go through its own proxy, which checks the scope on every connection (the name and every
  address it resolves to, connecting only to an address it checked), paces each host, and records
  each request and response by SHA-256. HTTPS is read with a certificate authority made for that one
  agent, whose key never touches the disk; the agent's own model API is tunnelled untouched.
- **Findings backed by traffic.** A finding cites the exchanges that prove it (`evidence_traffic`, with
  a role and a quote). `indra traffic list|show|verify|replay`, the engagement's **Traffic** view, and
  **Check evidence** on a run say whether each citation still holds.
- **Retest a finding.** **Retest** on a finding (or the new `sh-retest` skill) re-checks it against the
  code as it is now, or replays its recorded traffic inside an engagement, and records reproducible,
  fixed or cannot confirm in the run's `retests.jsonl`. `indra review retest` records one by hand.
- **Lessons with evidence.** Triage and retests turn into lessons for the codebase, each tied to the
  findings it came from: reversing a triage withdraws that evidence. The next review hands its hunters
  the lessons for their class (`indra lessons`). Knowledge > Lessons lists them; adopt or retire one.
- **Coverage.** An engagement shows which scope entries its agents reached and which not yet; a review
  run shows which entry points and classes its hunters probed.
- **Steer now.** A message the agent reads after its next tool call, mid-turn, without stopping it
  (Claude Code agents started from the console, here or on machines that dial in).
- **Approval rules by command.** `[approvals]` (and a profile's `approvals`) allow or deny Bash requests
  by their first words. An allow covers one plain command only; a deny is found anywhere, behind
  `sudo`, `sh -c` or in a pipeline. Each decision says who made it: a rule or a person.
- **Noise and budgets.** Pace presets (quiet, careful, balanced, aggressive); a host that answers 429
  or 503 is backed off by its `Retry-After`. An engagement's **budget** caps what all its agents spend:
  told to wrap up at 90%, stopped at 100%.
- **Model fallbacks.** A profile's `fallback` list takes Claude Code's model calls when Anthropic fails
  (429, 5xx, overloaded): a gateway with its own key, or a local model on Ollama. The agent's login
  never goes to a fallback.
- **Untrusted output, framed.** SIEM search results, workflow files read from repositories and recorded
  responses reach agents between nonce-tagged markers, as data, not instructions.

## v0.17.0

- **Own branch per agent.** **Work on its own branch** under Run an agent gives the agent a git
  worktree on a new branch, so agents working on one repository never edit the same files. When
  it stops, its session offers **Merge into `<base>`**, **Keep branch** (to push it or open a pull
  request) or **Discard**. A merge that conflicts is undone and leaves your branch as it was.
  Inspired by Claude Squad, Vibe Kanban and ClickHouse's multiagent-terminal.
- **Spending limit.** A Claude Code agent stops once its API calls cost a set amount, per launch
  (Run an agent > More options) or per profile (`max_budget_usd`), through Claude Code's own
  `--max-budget-usd`. Inspired by OpenHands' per-run budget.

## v0.16.0

- **Status** (`#/pad` in the console): every session in one list, the ones waiting for you
  first, then the ones at work, then what just finished. Each row has a small animated symbol
  that moves while the agent works (a spinner while it thinks, a cursor while it writes, its own
  motion for reading, editing, running a command, the web and subagents) and holds still while it
  waits for you (`!` for an approval, `?` for a question) or has finished (a tick or a cross). The
  state is always written beside it, so neither the symbol nor its colour is the only signal.
- A notice at the top says how many requests wait and opens them one after another, the
  longest-waiting first. Keys `1`-`9` open a row and Enter opens the next request.
- **Hold to allow.** Allowing a tool request now takes a 0.6 s press and hold (pointer, Enter or
  Space), so a stray tap or click never approves anything. Deny is still one tap, with an optional
  reason. This applies on Status, in Sessions and on a process page.
- **Answer an agent's questions from the console.** Claude Code's `AskUserQuestion` shows as
  numbered options (single or multiple choice, or your own text). Pick one, then hold Send. The API
  takes `answers` on `POST /api/procs/{id}/permission` and accepts only the questions that were
  asked.
- **Alerts**: a desktop notification (or a toast while you look at the console) and an optional
  chime when an agent asks for you or finishes. They are off by default and switched on from
  Status. They work on every page.
- **A cleaner console**: a header bar with the main sections (the rest under More) in place of
  the sidebar, content centred at a readable width, a quiet neutral palette where colour marks
  only what needs attention, and the state symbols in Sessions and on Home. It works at phone
  width.
- `GET /api/procs` reports each agent's `phase` and current `activity` (the tool it uses or asks
  for).

## v0.15.0

- **Attack surface: what actually impacts you.** A review run's page:
  - ranks its vulnerabilities by who can reach them: from the internet, after login, internal only, or
    not at all;
  - shows the path an attacker takes to each (Internet, then `POST /api/login`, then the finding);
  - draws the whole surface as a graph: entry points, components, findings, sinks, dependencies and
    their CVEs.
- **CVE reachability:** recon now records whether each CVE's vulnerable code is called, with the call
  sites, and the verifier records each finding's entry point and who can reach it. The new
  `sh-attack-surface` skill fills these in for older runs.

## v0.14.0

- **MCP & tools: any third-party tool for agents, managed from the dashboard.** Settings > MCP & tools
  (or `[[tool]]`) holds:
  - any MCP server, started from a command or reached at a URL: EDR, threat intel, ticketing,
    scanners, a vendor's own SIEM server;
  - read-only data sources: Wazuh, Elastic, OpenSearch, Splunk and log files.

  Give each tool to profiles, or pick tools per launch. Test checks a tool works. Secrets go into a
  private config file, never onto a command line, and the file is deleted when the agent exits.
- **Search data sources** with `indra siem search`.
- **Check detections:** on an engagement, see which of its steps your SIEM alerted on, which it
  missed, and the ATT&CK techniques its rules named. One click drafts detection rules for what was missed.
- **Blue-team skills:** `sh-detection-rules` (Sigma rules with noise measured on your logs and a test for
  each), `sh-log-triage` (incidents, timelines, indicators and verdicts) and `sh-hardening` (an ordered
  fix plan, each step with how to verify it).

## v0.13.0

- **Engagements: test live systems inside a written scope.** Each engagement records:
  - who authorized it;
  - what may be tested (hosts, `*.domain`, IPs and CIDRs, minus exclusions) and when;
  - the one machine its agents run on;
  - how many calls per second each host takes.
- **Every tool call is checked.** Agents in an engagement run Claude Code with `indra guard` as a hook.
  Each call that names a host outside the scope, or runs outside the window, is refused with the
  reason. The rest are paced per host and logged.
- **A tamper-evident audit log**: launches, approvals, every tool call and its result, chained by
  SHA-256, merged across the console and the machine, and exported as CSV or JSONL.

## v0.12.1

- **Ollama models that cannot load fail before the agent starts**, with what to do (update Ollama,
  or pull the model again), instead of as an API error inside the agent.
- **A run that ended in an error is not asked for learnings**, and an error in answer to the
  learnings question is not proposed as one.
- **Learnings are global.** Every harness has the global memory (shared by every project and agent),
  and accepted learnings go there unless you pick another vault.
- **Replies and README files render as Markdown** in Sessions and on run pages: headings,
  lists, tables, quotes, links and code. HTML in them is shown as text, never run, and
  images are never loaded.
- **Why the context is big, and a smaller one.** The Context panel says how much the agent started
  with before doing anything (Claude Code's instructions, the tools of each MCP server, skills,
  CLAUDE.md). **MCP servers: none** (Run an agent > More options, or `mcp = "none"` in a profile)
  starts it without MCP servers.

- **`indra node restart`** restarts a machine's link to the hub, so it runs the version `indra
  update` just installed. `indra update` says so on a joined machine. `indra node stop` stops it.
- **`indra node connect` runs in the background** (and again at each sign-in) and gives the
  terminal back; `--foreground` keeps it in the terminal as before.
- A machine on an older indra than the hub gets a note on its card with what to run, and requests
  it does not know yet say the same instead of "unknown request".

## v0.12.0

- **Threat models.** `threat model this repo` (or the threat-model workflow) maps the data flows, draws
  the trust boundaries with the controls found at each, and ranks STRIDE threats by risk, with a data
  flow diagram. It also works on a design document (`design:<file>`) or a change (`since:<ref>`). The
  run's page shows the boundaries and the open threats.
- **Reviews hunt where it matters.** A security review now threat-models first and hunts only the
  classes with an open threat, each hunter starting from a short brief; findings link to their threats.
- **Fewer tokens.** An unchanged codebase is not mapped twice, `since:<ref>` reviews only what changed,
  and Sessions shows each session's tokens, cache share and cost, with a hint when a long context makes
  every turn expensive.

## v0.11.0

- **Sessions, like Claude Code online.** Your agents as conversations: a list on the left (search, New,
  live status), the selected one in the middle with its tool steps folded to one line
  each, Allow and Deny for what it asks, and a box to reply (queued while it works) or to
  continue it once it ended.
- **What it worked on, at a glance:** the machine, folder and git branch, the agent and model,
  how full its context is, its task list, the files it changed (click one for the diff), and
  the pull requests it linked.
- **Browse the folder it works in.** Files on the right lists the folder the agent works in, on
  any machine; click a file to read it. Code (in replies, files and diffs) shows with line
  numbers and a Wrap lines switch. Read-only, never outside that folder, operators and admins.
- **Sessions are kept.** Finished sessions come back after the console restarts.

## v0.10.0

- **Workflows run on a schedule.** Click Start in the workflow editor: every hour, every day or
  weekday at a time, every week, or any cron schedule (`schedule = "0 9 * * 1-5"`).
- **If blocks.** An If checks something (a step failed, its output contains a text, an input
  is a value) and has a Yes and a No arrow; the side not taken is skipped.
- **Loops in the graph.** Drop For each or Repeat until on a step; it shows on the step, with
  an arrow back for Repeat. Click an arrow to run the next step on success, on failure or
  either way. The old Conditions and loops form is gone.
- Create with Claude knows schedules, If and branches; the run page shows what each If answered.

## v0.9.0

- **Roll out with Jamf, Intune or any MDM.** Machines > Add many machines makes one enrollment
  key for a whole fleet (expiry, machine limit, revoke), with ready-made scripts.
- **Organization settings.** `defaults.toml` (starting values) and `managed.toml` (enforced) in
  the system folder; Settings shows what your organization sets. `indra join` can take the hub
  and key from them.
- **A friendlier console.** Board edits and the Run an agent prompt survive refreshes, leaving
  unsaved changes asks first, admin-only buttons show to admins only, passwords are typed in
  masked dialogs, errors stay until closed, and Sign out works on phones.
- **Safer by default.** Only admins can start an agent that never asks for permission, and it
  shows a warning; outside links are web addresses only.
- **Fixes:** machines joining with one key at the same moment are never refused; memory notes
  on Windows and terminals on macOS no longer lose a race.

## v0.8.1

- **Choose where agents work** on any machine from the Machines page, with a folder browser.
- **Machines reconnect** by themselves after the hub or the machine was down.
- **Fixes:** dropdowns that showed nothing (Claude's "default" mode), workflow Output closing
  every few seconds, MCP servers that failed silently (the process page now says how to fix
  them). The default Ollama server can be saved.
- Releases stay hidden until every file is uploaded, so `indra update` never gets half of one.

## v0.8.0

- **Add a machine with one command.** Machines > Add a machine gives a line to paste on the
  other computer: it installs indra, joins, names itself, finds its agents and keeps running in
  the background. No SSH, no open ports.
- **A simpler console:** Home with a Get started checklist, a shorter menu (the rest under
  More), plain page names, and Run an agent with four fields.
- `indra node status`, `folders` and `leave` on a machine; Remove in the console.

## v0.7.0

- **Accounts.** Give agents credentials from the hub on any machine, track what each account
  used, set daily and monthly limits, and route runs to the account with the most left.

## v0.6.1

- Releases are named `v<version>`, published to crates.io (`cargo install indra`), and the
  README describes indra as it is now.

## v0.6.0

- **Workflows grew up:** shell command steps, conditions, loops (for each, repeat until),
  failure handling, stop steps, and Start and End blocks in the editor.
- **Create with Claude:** describe a workflow and Claude Code builds it, through indra's MCP
  server (`indra mcp`).
