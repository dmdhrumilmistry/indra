# The indra CLI: overview

A tour of what the `indra` binary does. The full reference is [tools/indra/README.md](../tools/indra/README.md).

## indra: memory and agent console

[`indra`](../tools/indra/README.md) is one Rust program (a single file for Linux / macOS / Windows) that
ships in this repo. It is named for Indra's net: an endless net with a jewel at every knot, each
reflecting all the others.

```bash
curl -fsSL https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.sh | sh   # Linux, macOS
irm https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.ps1 | iex       # Windows
```

(see [Quick start](install.md#quick-start); or build it: `cargo install --locked --git https://github.com/dmdhrumilmistry/indra indra`).

### Long-term memory (`indra mem`)

Without memory, every review starts from zero: it re-flags the sanitizer that was cleared last
week and re-learns the same framework quirk on every codebase. The `sh-memory` skill gives the
harness a memory that persists across runs, stored as a graph of small Markdown notes.

- **After recon**, the pipeline recalls what earlier runs learned about each class it is about to
  hunt (past findings, known guards, confirmed false positives) and hands it to that hunter.
- **After the report**, it records verified findings and false positives (never evidence,
  payloads or secrets) and up to five judged learnings.
- **Two vaults:** `<target>/.security-harness/memory/` for codebase-specific knowledge (gitignored
  with the rest), and a per-user global vault for portable techniques only.

Memory is optional. Without `indra` installed, or with `memory:off`, the pipeline runs exactly as
before. You can also use it directly:

```
/sh-memory what do we know about SSRF in this codebase
indra mem --vault .security-harness/memory tree          # the memory graph, in the terminal
indra mem recall "django raw sql"                        # what do we know about this?
```

A vault is an ordinary Obsidian-compatible folder, so you can also open it in Obsidian.

**Bring knowledge in, send findings out.** `indra mem import` copies an Obsidian vault, a Notion
export, a GitHub wiki or any Markdown folder into a vault, turning its links into wikilinks. The
`sh-publish` skill files a review's findings in Jira, Confluence, GitHub issues or Notion
through their official MCP servers: it asks before creating anything, never opens a duplicate,
and never sends evidence, payloads or secrets. See
[Knowledge base and integrations](guides/knowledge-base.md).

### Agent console (`indra serve`)

A local web console for the harness, and for any other agent harness:

```bash
cd indra && indra serve --target ~/code/my-api     # prints a URL with an access token
```

- **Agents, skills, prompts:** read and edit every definition the harness is made of, and see
  what each one uses and is used by.
- **Graph map:** stages run agents, agents spawn agents and load the `sh-kb-*` skills,
  everything reads its references.
- **Memory:** the memory vaults drawn as graphs.
- **Runs:** each `.security-harness/run-*` and `pr-*` with stage progress, findings per class,
  severity and status counts, and every file it wrote, live. From a finished run, record it into
  memory, build the publish plan for Jira, GitHub, Confluence or Notion, or post a PR review.
  Start a pull request review from the console, triage each finding (a false positive's reason
  becomes a learning), and compare a review with the last one: new, fixed and still open.
- **Tools:** the PR review cache, local run metrics, the skills mirror and install, and the
  site build: everything `indra review`, `indra skills` and `indra dev` do, from the browser.
- **Launch:** start a review through Claude Code (or Codex, Gemini CLI, your own runner) and
  watch it work: every subagent it spawns, each one's tool calls, refused permissions, and the
  final cost. Stop stops the whole process tree.
- **Agent control:** approve or deny each tool request, switch an agent between permission modes
  (manual, acceptEdits, auto, plan, ...) and models while it runs, interrupt it, or send it a
  follow-up. **Profiles** bundle runner, model, mode, tools and environment, so a strong model can
  plan and the model you pick (or a local one through Ollama) does the work. A profile can also
  keep Claude on Anthropic and hand just its subagents to a local model, through indra's model
  router, which keeps your credentials off the model server. `indra claude -m qwen3-coder` runs
  Claude Code itself on a local model, in your terminal or the console's.
- **Marketplace:** browse Claude Code plugin marketplaces (Anthropic's skills and official
  directory built in, add any other) and install their skills, agents and commands for Claude
  Code, Codex or a harness, or as native Claude Code plugins; update and remove them later.
- **Plan and delegate:** a strong model (Opus, Fable, a big Codex model) plans; you review the
  steps; cheaper or self-hosted models (Haiku, Ollama) carry each one out; a reviewer checks the
  result. Each role is a profile, so any runner fits any role, and the cost per role is shown.
- **Knowledge:** agents can start with the memory notes relevant to their task and finish by
  proposing what they learned; you review proposals in an inbox and accept them into memory.
  Vaults are searched, edited and linked in the console, and each agent shows how full its
  context window is.
- **Terminals:** `indra attach` follows and steers an agent from your own terminal, and
  `indra serve --shell` adds a real terminal in the browser: a shell or Claude Code in a target,
  or an agent's own session.
- **Secrets:** tokens agents need live in an encrypted store, are referenced from profiles
  (`JIRA_TOKEN = "secret:jira"`), are scoped to profiles and machines, reach the agent only in
  memory at launch, and are redacted from everything it prints.
- **Board:** work items in To do, Running, Review, Done and Failed. Run one with a profile; it
  moves to Review when the agent finishes. Connect Jira, GitHub Issues or ClickUp to import
  tickets, run them (automatically if you like) and report results and state back. See
  [the board guide](guides/board.md).
- **Security:** six pages that do in the browser what the commands and skills do: **Autopilot**
  (start it from a form, follow its runs), **Detections** (rules, fixtures, backtest, coverage),
  **SOC** (shift summary, what changed, timeline, indicators, e-mail analysis), **Dependencies**
  (inventory, known vulnerabilities, upgrade plan), **Reports** (every report the skills wrote, with
  its check) and **Checks** (run check, scanner import, CVSS calculator). See
  [the console's security pages](guides/console-security-pages.md).
- **Workflow editor:** build workflows as a graph by dragging tasks, reusable components and
  whole workflows (as one step) onto a canvas and connecting them; it saves plain TOML.
- **Settings:** configure everything from the browser: runners, remote nodes, workflows,
  presets, harnesses, capacity, or the raw `indra.toml`. Each save is checked and applies at
  once, and your comments in the file are kept.
- **Pivot:** redirect an agent mid-run. *Continue* resumes its own session with your new
  instruction, so it keeps everything it learned; *Fresh* starts a new agent briefed with what
  the first one was asked and found. Keep the original running to try two directions at once.

<table>
  <tr>
    <td width="33%"><img src="../assets/screenshots/graph-map.png" alt="Graph map of the harness"><br><sub><b>Graph map:</b> stages, agents, skills and prompts</sub></td>
    <td width="33%"><img src="../assets/screenshots/run.png" alt="A run being monitored"><br><sub><b>Runs:</b> stage progress and findings per class</sub></td>
    <td width="33%"><img src="../assets/screenshots/memory.png" alt="The memory graph"><br><sub><b>Memory:</b> findings, guards and false positives</sub></td>
  </tr>
</table>

### Agents on many machines (`indra nodes`, `indra run`)

Run agents on this machine and on any other machine you add, and orchestrate them:

- **Machines:** a machine joins with one command from the console's **Machines > Add a machine**
  (`indra join <hub> <code>`; its name, system and agents are detected, and it keeps running in
  the background). It dials in (no open port, no SSH; a direct
  WebRTC channel when possible, relayed otherwise; it reconnects on its own and loses no output),
  or is reached over SSH as a fallback. Either way it runs only its own configured runners.
- **Workflows:** a graph of agent tasks across nodes, run in dependency order within each
  node's capacity, with retries, skip-on-failure and cancel. Run one with `indra run nightly`
  (cron and CI friendly) or from the console.
- **Automations:** a workflow can start on a schedule, a new file, alerts in a data source, a signed
  webhook or after another workflow, with a budget per run and a limit per hour. 22 templates
  (`indra workflow templates`) are saved turned off until you enable them. See
  [workflows and automations](guides/workflows-and-automations.md).
- **Fan-out:** one prompt across any set of repositories on any machines, from the console.

<table>
  <tr>
    <td width="50%"><img src="../assets/screenshots/nodes.png" alt="The Nodes page: this machine, a reachable build box, and an unreachable node"><br><sub><b>Nodes:</b> health, runners and capacity of every machine</sub></td>
    <td width="50%"><img src="../assets/screenshots/workflow.png" alt="A workflow running across two machines"><br><sub><b>Workflows:</b> tasks across machines, in dependency order</sub></td>
  </tr>
</table>

See [Nodes and orchestration](../tools/indra/README.md#nodes-and-orchestration) for the setup and
how remote execution stays safe.

### Security commands

No model and, unless said, no network:

```bash
indra deps list ./api                        # the packages a folder pins
indra deps audit ./api --fail-on high        # known vulnerabilities (sends names and versions to OSV)
indra review import out.sarif --target ./api # scanner results as a review run of candidates
indra ioc email reported.eml                 # static analysis of a saved e-mail
indra review cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'    # 9.8 critical
indra detect test detections/                # Sigma rules against their fixtures
indra siem summary wazuh                     # a shift summary of a data source, read-only
```

The skills that use them are in [Everyday security work](guides/everyday-security-work.md) and
[Blue team](guides/blue-team.md).

**Design:** [architecture](architecture.md) (agent control, profiles, secrets, transport,
the board, graph workflows). **Guides:** [handling agent processes](guides/processes.md) (watching, stopping, logs,
capacity, troubleshooting), [pivoting agents](guides/pivoting.md),
[local models with Ollama](guides/local-models.md),
[reviewing pull requests from the console](guides/review-loop.md),
[autopilot](guides/autopilot.md), [blue team and detection as code](guides/blue-team.md),
[everyday security work](guides/everyday-security-work.md),
[the console's security pages](guides/console-security-pages.md),
[workflows and automations](guides/workflows-and-automations.md), and
[knowledge base and integrations](guides/knowledge-base.md). What is still being finished is
tracked in [the checklist](checklist.md).

<p align="center"><img src="../assets/screenshots/pivot.png" alt="Pivoting an agent: continue its session with a new instruction" width="720"></p>

<p align="center"><img src="../assets/screenshots/settings.png" alt="The Settings page: editing a workflow and its tasks in the browser" width="720"></p>

The security harness is the default profile. A plain Claude Code project (`.claude/agents`,
`.claude/skills`) is picked up automatically, and a custom harness is a few lines of TOML.
It is locked down like a remote shell: loopback only, a token on every call, DNS-rebinding and
CSRF checks, no shell, and file access confined to the harness. `indra ls` and `indra check`
give the same picture in the terminal.
