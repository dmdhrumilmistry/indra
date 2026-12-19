# Checklist

What is being finished, what is done, and what is still open. New items go to the end of
their section; nothing is deleted, items are checked off with the change that did them.

## Claude Code on Ollama

- [x] `provider = "ollama"` for a whole agent (Claude Code, Codex) and `subagent_provider` for
      Claude's subagents only (#32)
- [x] The model router: routes by model, streams, keeps every credential off Ollama (#32)
- [x] Workflow tasks override `model` and `provider`; Launch has **Runs on** (#32)
- [x] One shared setup for Claude Code on Ollama (console launches, terminal, CLI)
- [x] `indra claude -m MODEL`: Claude Code in your own terminal on an Ollama model, with checks,
      `--pull`, `--subagents`, `--profile`, `--dry-run`
- [x] Preflight checks: server up, model pulled, tool calling, context window, Ollama version
- [x] Tell Claude Code the real context window (`CLAUDE_CODE_MAX_CONTEXT_TOKENS`); it assumes
      1M for models it does not know and would never compact
- [x] Browser terminal: Claude Code with a profile (an Ollama one included), and resuming an
      Ollama agent's session on Ollama, not Anthropic
- [x] Console: Ollama card on Tools (server, models, tool support, context, pull with progress)
- [x] Launch warns before starting an agent on a missing or unsuitable Ollama model
- [x] Docs: `indra claude`, the context window, the checks
- [x] Browser terminal: the profile was dropped by term.js before it reached the server (found
      by running the real Claude Code TUI through the terminal; fixed)
- [ ] Test against a real Ollama server (needs permission to run the Ollama binary in the
      test container; done so far against a stand-in that speaks Ollama's API)

## Review loop

- [x] Start a PR review from the console, triage findings, compare runs (#33)
- [x] Claude Code on Ollama end to end: `indra claude`, terminal profiles, checks, pulls (#34)

## Partly implemented (from the audit)

- [x] Settings > General save drops `[server] webrtc` and `ice_servers`; no UI for them
- [x] Runner form drops `model_args` (Customize or Edit on codex or gemini breaks `model`)
- [x] Workflow "Edit as form" drops `component`, `workflow` and `pos` on tasks
- [x] Settings forms in general: keep keys a form does not show instead of dropping them
- [x] Nodes that dial in (no `ssh`): the form requires ssh, the summary prints "undefined",
      `/api/nodes/runs` and `indra nodes` only work over SSH (runs now come over the link)
- [x] TURN servers cannot carry a username and credential
- [x] Linear is named in the architecture docs but there is no Linear connector
- [x] A fresh pivot cannot switch runner, profile or model (the guide says it can)
- [x] Tracker import stops at 50 items (no paging)
- [x] Leftover "bundled script" wording and a stale `scripts/` folder after the Python removal
- [x] Dead `/api/memory` endpoint
- [x] Board: the Run form cannot pick a runner
- [x] Runs on remote nodes are listed but cannot be opened, triaged or posted: the Nodes page
      now copies a run to the hub (over SSH or the link) and opens the copy
- [x] tools/indra/README.md Settings table lists 7 of the 13 tabs

## Install and release

- [x] One-line installers: `install.sh` (Linux, macOS) and `install.ps1` (Windows), checking SHA-256
- [x] `indra update` (and `--check`): the binary updates itself, checking SHA-256
- [x] Release workflow: tag must match the crate version; `SHA256SUMS` and the install scripts on
      each release; install instructions in the release notes
- [x] Docs lead with the one-liners; the console's Add a machine shows install, then connect
- [x] Cut the first binary release (`indra-v0.2.0`) and try the one-liners against it (the
      install.sh one-liner installed 0.2.0, a 14.5 MB static Linux build; `update --check` agreed)
- [x] Release from Actions (Run workflow with a version), for when tags cannot be pushed (#37)

## Requested next

- [x] Terminal: prompt icons render (Nerd Font symbols bundled, UTF-8 locale) (#38)
- [x] Workflows take inputs; **pr-review** and **security-review** are built-in workflows;
      Runs has **Run a workflow** instead of a PR-only form; `indra run NAME --input k=v`
- [x] Users and roles (RBAC) for the console instead of an access token in the URL: sign-in,
      viewer/operator/admin checked on every call, Settings > Users, `indra user`, audit log
- [x] Manage terminals: tabs in one terminals page (+ New, a close button per tab, Start again,
      keyboard shortcuts), console buttons add tabs to an open page, and **Running terminals** on
      the Terminal page with Close (ends background jobs too)
- [x] Cut `indra-v0.3.0` so `indra update` brings the icon fix, workflow inputs, users and
      terminal tabs to installs of 0.2.0
- [x] Automatic updates: a daily background check tells you about new releases, and
      `indra update --auto on` installs them by itself (SHA-256 checked; the console shows it too)
- [x] Tab completion: `indra completions` for bash, zsh, fish and PowerShell, set up by the
      installers, refreshed by `indra update`
- [x] Workflow editor: delete a step (button at the top of the panel, x on the step, Delete key,
      Undo); steps added from the palette no longer land on top of each other
- [x] Workflows as code: `<repo>/.indra/workflows/*.toml`, picked up from every harness root and
      target, saved there from the editor (Saved in), seen after a `git pull`, bad files listed
- [x] Built-in profiles (planner, worker, builder, reviewer) and team (plan-and-build), so the
      Team form and shared workflows work with no configuration (the empty Planner/Worker bug)
- [x] Skills as workflow steps (`skill = "<name>"`, Skills in the palette); "components" are now
      called saved tasks in the console
- [x] Terminal shell is configurable (`[terminal]`, Settings > General) and pickable per terminal
- [x] Several boards: create, rename, delete (move or drop items), trackers per board, move items
- [x] Release: each indra release is marked Latest once complete; `latest` input marks one (#44)
- [x] Shell steps (`run`), on any node, with values passed as environment variables only
- [x] Conditions (`when`), `on = "failure" | "always"`, `allow_failure`, `{steps.X.output}`
- [x] Loops: `foreach` (copies per item) and `until` with `max_runs`
- [x] `indra mcp` (MCP server: guide, list, get, validate, save) and **Create with Claude**
- [x] Stop steps (`stop = "success" | "failure"`) and Start/End blocks in the editor
- [x] A local step without a target runs in the harness's first target (saving a workflow with
      steps dragged from the palette failed with "has no target")
- [x] Releases are `v<version>` (no `indra-` prefix); installers and `indra update` read both
- [x] Each release is published to crates.io (`cargo install indra`) with `CARGO_REGISTRY_TOKEN`
- [x] Accounts: credentials from the hub for agents on any node, usage per account and per
      machine login, limits, cooldown after usage limits, routing (most left by default), the
      Accounts page and `indra accounts`
- [x] Adding a machine is one command: **Machines > Add a machine** gives a code (once, an hour)
      and a line to paste there (`INDRA_JOIN` in the installers, or `indra join <hub> <code>`);
      the machine names itself, reports its system and agents, and keeps its link running in the
      background (systemd, launchd, Windows sign-in); `indra node status`, `folders`, `leave`;
      **Remove** in the console
- [x] Joining works on a console that listens on the network (its settings are locked there:
      "Add a machine" used to fail without a visible error)
- [x] Folders agents work in are changed from the console for every machine (this one too):
      a folder browser over the machine's link (names only), checked and kept by the machine
- [x] Machines reconnect after the hub or the machine was down; a machine the hub does not know
      keeps retrying (the hub may run with another config), and stops only when removed; a
      supervisor restarts a background link that failed (Windows, Linux without systemd)
- [x] Blank selects everywhere: a select set to a value it has no option for (Claude's `default`
      permission mode) now shows that value
- [x] Workflow step Output stays open while the page refreshes
- [x] The process page lists the agent's MCP servers and says how to fix one that failed or
      needs a login
- [x] The default Ollama server can be saved (Tools > Local models > Save as default)
- [x] MDM roll-outs (Jamf, Intune, any script): reusable enrollment keys (expiry, machine limit,
      revoke; stored hashed) with ready-made scripts; organization settings in `defaults.toml`
      (under the user's) and `managed.toml` (enforced, shown in Settings); `[join]` lets
      `indra join` run with no arguments; joining again is a no-op
- [x] Console review fixes: Board forms survive the refresh and cards move without dragging
      (Move to); the Run an agent prompt is kept as a draft; leaving a page with unsaved changes
      asks first; admin-only buttons show to admins only; passwords in masked dialogs; errors stay
      until closed; Sign out and Theme on phones; waiting approvals in the tab title; confirms for
      Stop, Cancel and Discard; a focus ring; a warning (and admins only) for bypassPermissions;
      outside links http(s) only; plain, consistent names; Run again for workflows
- [x] Workflows, simpler: schedules (cron, local time; the Start block and `schedule`), If steps
      with Yes and No edges (`if` and `branch`; a step both sides reach runs after the side that
      ran), For each and Repeat until as bands on a step with a loop-back arrow, link conditions
      on the arrow; conditions picked from lists; the old Conditions and loops form is gone
- [x] Sessions: agents as conversations like Claude Code online (sessions list with search,
      conversation with folded tool steps, reply or continue, approvals; a side panel with the
      machine, folder, branch, context, task list, changed files with diffs and linked PRs);
      finished sessions are kept on disk and come back after a restart
- [x] Threat models (`sh-threat-model`, the threat-model workflow): data flows, trust boundaries
      with their controls, STRIDE threats ranked by risk, a hunt plan; shown on the run's page; a
      security review threat-models first and hunts only open threats
- [x] Fewer tokens: recon reused when the code is unchanged, `since:<ref>` incremental reviews,
      focus briefs per hunter, and tokens, cache share and cost per session in Sessions
- [x] A simpler console: Home with a Get started checklist, a shorter menu with the rest under
      More, plain page names (Run an agent, Running, Results, Machines), and Run an agent with
      four fields and the rest under More options

- [x] Engagements: written scope (hosts, *.domains, IPs, CIDRs, exclusions), window, one machine,
      pace and authorization; `indra guard` hook refuses out-of-scope or out-of-window tool calls,
      paces and logs the rest; SHA-256-chained audit log merged across console and machine, CSV/JSONL
- [x] MCP & tools (Settings > MCP & tools, `[[tool]]`): any third-party MCP server (command or URL)
      and read-only data sources (Wazuh, Elastic, OpenSearch, Splunk, log files), Test, given to
      agents by profile or per launch through a private, temporary MCP config
- [x] Blue team: Check detections on an engagement; sh-detection-rules, sh-log-triage and
      sh-hardening skills
- [x] Attack surface graph on a run: entry points to components to findings and CVEs; what is reachable
      from the internet or after login, with paths; CVE reachability from recon; sh-attack-surface
- [x] Recording proxy and evidence-verified findings (`indra traffic`, `evidence_traffic`, Check evidence)

## From the ARTEX comparison

See [Ideas from ARTEX](artex-comparison.md) for the reasoning and the order.

- [x] Coverage: in-scope hosts against the audit log; entry points against the attempts ledger
- [x] Steering: a queued message delivered after the next tool call (PostToolUse) or as the turn
      ends (Stop), through `indra guard steer`
- [x] Lessons with evidence: cue, action and source finding; withdrawn when the triage is reversed
- [x] Pacing presets and backoff on 429 and 503; a budget across an engagement
- [ ] A budget across a workflow (an engagement has one; a workflow's agents each have their own)
- [x] Approval rules by argv prefix, and who decided each approval
- [x] Retest a finding: reproducible, fixed or cannot confirm (static, or live by replaying traffic)
- [x] Untrusted output framing for indra's own MCP servers, data sources and recorded traffic
- [x] Failover between model providers in the router

## Every agent, every login

- [x] Codex and Gemini CLI in engagements: guard, steering and approval rules as their hooks
      (tested against both CLIs with a stand-in model server and the real `indra guard`)
- [x] Codex and Gemini output read (`codex-json`, `gemini-stream-json`): tools, sessions, tokens
- [x] Spend estimated from tokens (`[[price]]`), spending limits kept by indra for every agent and
      login, engagement budgets and account limits counting the same spend
- [x] OAuth accounts for Codex (agent identity token) and Gemini CLI (Google access token)
- [x] Model fallbacks through accounts (API key or Claude subscription OAuth token)
- [ ] Approve a Codex or Gemini request from the console (they have no control channel indra
      drives yet: Codex's app server, Gemini's ACP mode)
- [ ] Test the Codex PermissionRequest hook against a real request that needs approval

## Detection engineering and SOC

- [x] `indra detect`: lint, test against fixtures or a log sample, convert to Lucene or SPL,
      backtest on a data source (read-only), ATT&CK coverage and a Navigator layer
- [x] `indra ioc`: extract indicators from any text, sweep a data source for them (read-only)
- [x] `indra siem summary`: a shift-handover summary with noisy rules flagged
- [x] MCP tools `siem_summary`, `siem_ioc_sweep` and `ioc_extract`; alerts, summaries and sweeps
      framed as untrusted data
- [x] Skills `sh-incident-response` and `sh-detection-coverage`; `sh-detection-rules`,
      `sh-log-triage` and `sh-hardening` updated; variant hunting and detection signals in all 15
      `sh-kb-*` knowledge bases
- [x] Correlation rules in `indra detect` (`event_count`, `value_count`, `temporal`,
      `temporal_ordered`), with sequence fixtures; the old `| count()` syntax stays unsupported
- [x] Built-in field maps (`--map ecs`, `--map wazuh`) and `indra detect maps`
- [x] `indra detect new`, `--format github|junit` on `lint` and `test`, `coverage --detections`, and a
      lint warning for rules that match only an indicator
- [x] `indra siem timeline`, `compare` and `silent`; MCP tools `siem_timeline`, `siem_compare` and
      `siem_silent`
- [x] `indra ioc extract --format stix`
- [x] Skills `sh-fix`, `sh-threat-hunt`, `sh-purple-team` and `sh-autopilot`; Contract blocks in every
      skill; four new vulnerability classes (19 `sh-kb-*` knowledge bases)
- [x] A console page for detections and coverage (0.23.0: Security > Detections)
- [ ] `indra detect backtest` on Splunk (it prints the SPL to run there today)
- [x] Correlation results in the `github` and `junit` output of `indra detect test --events` (0.22.1)
- [ ] Correlation backtests on search sources (Elastic, OpenSearch, Wazuh)

## Not planned yet (the docs say so)

- [ ] OS keychain backend for secrets
- [ ] Several hubs sharing one fleet of nodes
- [ ] A DAST bridge for `needs-runtime` findings

## Skills any model can follow

- [x] Every skill, agent prompt and `sh-kb-*` knowledge base rewritten as numbered steps, decision
      tables, a worked example, a template per output file and a check command
      (`plugins/indra/references/skill-style.md`)
- [x] All 19 knowledge bases have a Procedure, a "Finding or not" table, a worked example with a safe
      near-twin and a "Severity for this class" table
- [x] Review agents as fixed procedures: hit lists, class ownership, search before filing, a verifier
      checklist and CVSS lookup table, duplicate marking, a reporter script
- [x] `indra review check`: stage by stage, evidence must quote the cited file within 3 lines
- [x] `indra skills check` and `indra skills lint`; `output-check` blocks in the report skills
- [x] `sh-autopilot` runs the output check in its done-when functions
- [x] Benchmark on a 1,000-line Flask app (14 planted vulnerabilities, 6 traps) with Claude Haiku and
      Claude Sonnet, before and after
- [x] Docs: [Writing skills](guides/writing-skills.md), the Checks section of
      [How it works](how-it-works.md)
- [ ] A run with a local open-source model
- [ ] The benchmark on more than one codebase and language, and more than one run per configuration
- [x] `indra mem show` piped to `head` panics on a closed pipe (0.22.1: any command into a closed pipe
      exits quietly)
- [x] CVSS scores computed by `indra review cvss` and checked by `indra review check` (0.22.1)
- [ ] The review check does not validate the threat model against the code (it checks the shape of
      `threat-model.json`, not whether the boundaries and controls are right)

## Agent red team (0.24.0)

- [x] Skill `sh-agent-redteam`: inventory, decided attack paths, canary test cases, optional run
      against a lab instance; routed from `/indra`, autopilot flow `redteam`, Reports kind
- [x] Second round of small-model runs of the six everyday skills, with fixes and re-runs
- [ ] The red-team skill has been run on one fixture only (a Python support-desk agent)
- [ ] The autopilot flow does not run the lab cases: that needs `run:` from a person

## Everyday security work, console pages, automations (0.23.0)

- [x] Skills `sh-scanner-triage`, `sh-dependency-audit`, `sh-cve-response`, `sh-phishing-triage`,
      `sh-disclosure` and `sh-authz-matrix`, routed from `/indra` and run by six autopilot flows
- [x] `indra deps list|audit` (OSV online, or offline from advisory files), `indra review import`
      (SARIF), `indra ioc email`
- [x] The console's Security menu: Autopilot, Detections, SOC, Dependencies, Reports, Checks, and a
      Checks panel on the run page
- [x] Workflow triggers (`watch`, `alerts`, `webhook`, `after`), `enabled`, `budget_usd`, notify
- [x] 22 workflow templates and `indra workflow templates|show|add`; eight more built-in workflows
- [x] The templates gallery and the Automations view in the console
- [x] Docs: [Everyday security work](guides/everyday-security-work.md),
      [The console's security pages](guides/console-security-pages.md),
      [Workflows and automations](guides/workflows-and-automations.md)
- [ ] Run the six new skills on a small model again after the instruction fixes
- [x] `indra workflow add post-incident-hardening`: an `after` trigger may name a built-in workflow
      (and `workflow add --config FILE` creates a missing file)
- [ ] Webhooks for callers on other machines without a reverse proxy
- [x] Mask the line after a secret in the evidence of an imported `secrets` finding
- [ ] Five advisories in indra's own dependencies that need changes upstream (`bincode`,
      `crypto-bigint`, `curve25519-dalek`, `pin-utils`, `unsafe-libyaml`)
