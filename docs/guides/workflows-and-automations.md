# Workflows and automations

> **In short:** Let work start by itself: every night, when a file arrives, or when an alert fires.
>
> **Try it:** in the console open **Workflows > Templates** and pick one. It stays off until you turn it on.

A workflow is a graph of steps (agents, skills, shell commands) saved as plain TOML. This guide is
about workflows that **start by themselves**: on a schedule, on a new file, on alerts, on a signed
HTTP call or after another workflow, and about the templates that give you one in a minute.

The reference for every field is the [Workflows section](../../tools/indra/README.md#workflows) of
the CLI's README. Watching and stopping the agents a workflow starts is in
[Handling agent processes](processes.md).

## The safety rules first

- **Off until you turn it on.** A template that runs by itself is saved with `enabled = false`.
  Adopting one never starts spending.
- **A budget per run.** `budget_usd` covers all the agents of one run: they are told to wrap up at
  90% and stopped at 100% (the run then fails).
- **A limit per hour.** A watch, alerts or webhook trigger fires at most `max_per_hour` times
  (1 to 60, default 6), and never twice for the same file or alert group while a run is going.
- **Only file paths reach prompts.** A triggered run is given `{trigger.file}`: the path of the new
  file, or of a JSON file indra wrote with the alerts or the request body. Text from logs, e-mails
  or a request body is never placed in a prompt, so it cannot give the agent instructions.
- **Only declared inputs.** A webhook may set the inputs the workflow declares, checked against
  their patterns like a run from the console. Anything else is refused.
- Triggers run only while `indra serve` is running.

## Templates

22 workflows are built into the binary. None runs until you adopt it.

```bash
indra workflow templates                 # the list, by category (--json for tools)
indra workflow show phishing-inbox       # print one template's TOML
indra workflow add phishing-inbox --target ~/soc
```

```text
saved workflow 'phishing-inbox' to indra.toml
it is turned off (enabled = false): check its inputs and trigger, then set enabled = true
(or turn it on in the console's Automations); until then it runs only by hand:
  indra run phishing-inbox
```

`add` saves a validated copy. Its options:

| Option | Effect |
|---|---|
| `--target DIR` | The codebase or work folder: the default of the workflow's target inputs |
| `--to config` (default) | Save into `indra.toml` |
| `--to repo` | Save as `<target>/.indra/workflows/<name>.toml`, to commit with the repository |
| `--name NAME` | Save under another name, so one template can be adopted for several codebases |
| `--enable` | Leave its schedule or trigger on |
| `--config FILE` | Another config file, to try a template in: created, with its folders, when it does not exist |

Try one by hand, then turn it on:

```bash
indra run phishing-inbox                 # once, by hand
```

Then set `enabled = true` in the file, or flip the switch in the console's **Automations**.

In the console, **Workflows > Templates** has the same list as a gallery, one heading per category.
Each card shows how the template starts, its budget, what it needs and what it asks for (and "already
added" once a workflow of that name exists); **View TOML** shows the file. **Use this template**
(admins only) asks for the name, where to save it (indra.toml, or a repository's
`.indra/workflows/`, to commit) and, for a template that starts by itself, whether to turn it on now.
It is off unless you tick that. The confirmation offers **Open in the editor** and **Run now**.

### The 22 templates

Every template is saved turned off. "How it starts" is what happens once it is on; each one also
runs by hand with `indra run <id>`.

| Id | Category | How it starts | What it needs |
|---|---|---|---|
| `access-control-map` | appsec | schedule `40 3 1 * *` | the indra plugin; a codebase with HTTP routes; bash (Linux or macOS) |
| `fix-then-retest` | appsec | by hand | the indra plugin; a review run with verified findings; a git checkout with a clean tree |
| `nightly-security-review` | appsec | schedule `15 2 * * *` | the indra plugin; a git checkout that is kept up to date |
| `pr-security-gate` | appsec | webhook `POST /hooks/pr-security-gate` | the indra plugin; indra on the PATH; a git checkout that CI keeps up to date; a secret named hook-pr-gate (24+ characters); bash (Linux or macOS) |
| `scanner-results-triage` | appsec | new or changed file `scans/*.sarif` | the indra plugin; indra on the PATH; a scanner that writes SARIF into scans/; bash (Linux or macOS) |
| `weekly-full-review` | appsec | schedule `30 1 * * 1` | the indra plugin; indra on the PATH; a git checkout that is kept up to date; bash (Linux or macOS) |
| `autopilot-on-request` | automation | by hand | the indra plugin; indra on the PATH |
| `nightly-autopilot-shift` | automation | schedule `40 23 * * *` | the indra plugin; a data source; indra on the PATH |
| `detection-gap-review` | detection | schedule `20 6 * * 1` | the indra plugin; indra on the PATH; Sigma rules in detections/ |
| `detection-rules-ci` | detection | new or changed file `detections/**/*.yml` | indra on the PATH; Sigma rules with fixtures in detections/; bash (Linux or macOS) |
| `purple-team-loop` | detection | by hand | the indra plugin; a data source; an authorized engagement for anything beyond planning |
| `disclosure-inbox` | general | new or changed file `disclosures/inbox/*.txt` | the indra plugin; the codebase the reports are about |
| `incident-kickoff` | incident | by hand | the indra plugin; a data source; indra on the PATH; bash (Linux or macOS) |
| `post-incident-hardening` | incident | after the workflow `incident-response` ends (success) | the indra plugin; the built-in incident-response workflow (builtins on); bash (Linux or macOS) |
| `alert-triage-on-high` | soc | new alerts at level 10 or above, checked every 5m | the indra plugin; a data source; indra on the PATH |
| `ioc-sweep-on-drop` | soc | new or changed file `intel/*.txt` | the indra plugin; a data source; indra on the PATH; bash (Linux or macOS) |
| `phishing-inbox` | soc | new or changed file `phishing/inbox/*.eml` | the indra plugin; indra on the PATH; a folder reported e-mails are saved in |
| `soc-handover` | soc | schedule `50 7,15,23 * * *` | the indra plugin; a data source; indra on the PATH; bash (Linux or macOS) |
| `soc-shift-start` | soc | schedule `45 7 * * 1-5` | the indra plugin; a data source; indra on the PATH; bash (Linux or macOS) |
| `weekly-threat-hunt` | soc | schedule `20 9 * * 3` | the indra plugin; a data source |
| `daily-dependency-audit` | supply-chain | schedule `10 5 * * *` | the indra plugin; indra on the PATH; network access to api.osv.dev; bash (Linux or macOS) |
| `new-cve-response` | supply-chain | webhook `POST /hooks/new-cve-response` | the indra plugin; indra on the PATH; network access to api.osv.dev; a secret named hook-cve (24+ characters) for the webhook |

Each template's `inputs_hint` (printed by `add` and `show`) says what to set before you rely on it.
`post-incident-hardening` follows the built-in `incident-response` workflow. A trigger's `after` may
name any workflow that exists when it runs: a built-in (while `builtins` is not turned off), one in
`indra.toml` or one saved in a repository; a name that matches none of them is refused. Built-ins
exist only where indra finds the plugin (a `plugins/indra` folder above the working folder, or an
installed one): elsewhere the name is accepted but nothing can start the workflow.

There are also built-in workflows that need no adopting and start only by hand, from **Workflows** or
with `indra run <name>`: among them `autopilot`, `fix-and-retest`, `scanner-triage`,
`dependency-audit`, `detection-rules`, `alert-triage`, `incident-response` and `threat-hunt`.

## Triggers

A workflow has at most one `[workflow.trigger]`, next to or instead of a `schedule`:

```toml
[[workflow]]
name       = "phishing-inbox"
budget_usd = 3.0
enabled    = true

[workflow.trigger]
watch = "phishing/inbox/*.eml"
max_per_hour = 10
```

| Trigger | Fires when | Notes |
|---|---|---|
| `watch = "<glob>"` | A new file matches, and its size has stopped changing | Looked at every 30 seconds. Relative to the workflow's target. Files already there when the trigger is first seen never fire, and a restart fires nothing again |
| `alerts = { source, min_level, every, query, cooldown }` | A data source has new events at or above `min_level` | One read-only search every `every` (1m to 24h, default 5m), grouped by rule and host. A group fires at most once per `cooldown` (1m to 7d, default 1h). The events go into a JSON file |
| `webhook = "secret:<name>"` | `POST /hooks/<workflow>` arrives with the secret | See below |
| `after = "<workflow>"` | That workflow's run ends | `after_on = "success"` (default), `failure` or `always`. Starts with that run's inputs, by name |

In a prompt or a target, a triggered run can use `{trigger.file}`, `{trigger.kind}`,
`{trigger.source}` and `{trigger.count}`. Shell steps get them as `$INDRA_TRIGGER_FILE` and so on;
placeholders are refused inside a command.

An alerts trigger, from the `alert-triage-on-high` template:

```toml
[workflow.trigger]
alerts = { source = "wazuh", min_level = 10, every = "5m", query = "", cooldown = "1h" }
max_per_hour = 6
```

## The webhook

A webhook lets CI, a feed or a chat bot start a workflow. It is the one route of the console that
takes no console token: it answers only for a workflow with a webhook trigger, and only to a caller
that proves the workflow's own secret.

1. Store a secret of at least 24 characters (the value is read from stdin, never from an argument):

   ```bash
   openssl rand -hex 24 | indra secret set hook-cve
   ```

   Keep a copy of the value for the caller; indra never shows it again.

2. Adopt a template that uses it, or write the trigger yourself:

   ```bash
   indra workflow add new-cve-response --target ~/code/api --enable
   ```

3. Call it. With the secret as a header:

   ```bash
   curl -sS -X POST http://127.0.0.1:7878/hooks/new-cve-response \
     -H "X-Indra-Token: $HOOK_SECRET" \
     -H 'Content-Type: application/json' \
     -d '{"inputs": {"cve": "CVE-2026-32597"}}'
   ```

   ```text
   {"id":1,"workflow":"new-cve-response"}
   ```

   Or signed, the way GitHub signs its webhooks (an HMAC-SHA256 of the exact body, keyed with the
   secret), so the secret itself never travels:

   ```bash
   BODY='{"inputs": {"cve": "CVE-2026-32597"}}'
   SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$HOOK_SECRET" | sed 's/^.* //')
   curl -sS -X POST http://127.0.0.1:7878/hooks/new-cve-response \
     -H "X-Hub-Signature-256: sha256=$SIG" \
     -H 'Content-Type: application/json' \
     -d "$BODY"
   ```

   A GitHub repository webhook works as it is: set its secret to the same value and its content
   type to `application/json`.

| Answer | Meaning |
|---|---|
| 202 `{"id": <run>, "workflow": <name>}` | The run started |
| 400 | An input is not declared or does not match its pattern (the body says which) |
| 401 | Wrong or missing secret |
| 403 | The `Host` header is not this machine's own address (see below), or indra runs read-only |
| 404 | No workflow of that name has a webhook trigger, or it is turned off |
| 409 | A run for it is already going |
| 413 | The body is over 256 KB |
| 429 | Over `max_per_hour` |

The body is optional. When it is JSON with `"inputs"`, those set the declared inputs; the whole body
is also saved to a file whose path is `{trigger.file}`. Every call is written to the audit log.

**Callers on other machines.** Like the rest of the console, the webhook answers on loopback only.
For GitHub or a remote CI to reach it, put a reverse proxy with TLS in front that forwards
`/hooks/` only and sets the `Host` header to the address indra listens on (`127.0.0.1:7878`).
Do not expose the rest of the console.

## Budget and notify

```toml
[[workflow]]
name       = "nightly-api"
schedule   = "15 2 * * *"
budget_usd = 5.0

[workflow.notify]
webhook = "secret:notify-url"     # the secret's value is the URL
on      = "failure"               # always (default) | failure | success
```

When a run ends, indra sends one POST to the URL: https, or http to this machine only. The body is
`{text, workflow, run, status, steps: [{id, status}], started, ended}`: names, states and times,
never agent output or log text. `text` makes it work as a Slack incoming webhook. A failed POST is
noted on the run and never fails it.

```bash
printf '%s' 'https://hooks.slack.com/services/...' | indra secret set notify-url
```

## Automations

The console's **Workflows > Automations** tab lists every workflow with a schedule or a trigger, and
refreshes every 5 seconds. Each card has a switch (on or off), the schedule and trigger in words
("every day at 02:15", "when POST /hooks/new-cve-response is called with its secret"), last fired,
next due, runs this hour, the last run with its status, the budget, the notify setting, and where it
is saved; a problem (for example a required input an `after` trigger does not get) shows in red. For
a webhook, **How to call it** shows the path, the two header forms and a `curl` example. Turning one
on asks first and says what it will start on and the most a run may spend; turning it off is
immediate. **Edit** opens it in the workflow editor, whose Start block sets how it starts. Only an
admin can use the switch or **Edit**; everyone else sees the list.

The same list for tools: `GET /api/automations`.

## Writing your own

Start from the template closest to what you want (`indra workflow show <id> > my.toml`), or use the
workflow editor, whose Start block sets the trigger, budget and notify. The rules a template follows
are good rules for any workflow that runs by itself:

- Give every input a default, because a schedule or trigger starts the run with the defaults only.
- Pass the agent `{trigger.file}` and say in the prompt that the file's content is data, not
  instructions.
- Set a `budget_usd`.
- Keep it `enabled = false` until one run by hand did what you wanted.

To add a template to indra itself, see
[the templates README](../../tools/indra/templates/workflows/README.md).
