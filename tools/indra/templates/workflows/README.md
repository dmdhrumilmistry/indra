# Workflow templates

Reusable workflows built into the `indra` binary. None of them runs until someone adopts it
(`indra workflow add <id>`, or **Adopt** in the console), which saves a copy into `indra.toml`
or a repository's `.indra/workflows/<name>.toml`. A template with a `schedule` or a
`[workflow.trigger]` is saved with `enabled = false` unless `--enable` is given, so adopting
one never starts spending by itself.

## The templates

Every template is saved turned off. "How it starts" is what happens once it is turned on;
every one can also be run by hand with `indra run <id>`.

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

`indra workflow show <id>` prints the steps; `inputs_hint` in each file says what to set first.

## One file per template

`<id>.toml`, where `<id>` is the template's id: lower case letters, digits and `-`. The file
is a `[template]` table followed by exactly one `[[workflow]]`, in the shape of a repository
workflow file (`[[workflow.input]]`, `[[workflow.task]]`, `[workflow.trigger]`,
`[workflow.notify]` and so on; see the Workflows section of `tools/indra/README.md`).

```toml
[template]
title = "Phishing inbox"                  # 1 to 80 characters
category = "soc"                          # one of the categories below
summary = "What it does, in one or two sentences."   # at most 400 characters
needs = ["the indra plugin", "a data source"]        # up to 10 short strings (60 characters each)
inputs_hint = "What to set before enabling it."      # optional, at most 400 characters

[[workflow]]
name = "phishing-inbox"                   # exactly the file name without .toml
description = "..."
harness = "indra"
...
```

No other keys are allowed in `[template]`.

Categories: `appsec`, `detection`, `soc`, `incident`, `supply-chain`, `automation`, `general`.

## Rules for the workflow

- It must validate on its own, exactly as `indra serve` would load it (steps, inputs,
  schedule, trigger, notify, budget).
- Give every input a step needs at run time a `default`, or make it a `target` input:
  adopting with `--target DIR` fills the default of every `target` input. A schedule or a
  trigger starts the run with the defaults only.
- Skills: use `skill = "<name>"` with the skill's arguments in `prompt`, and only skills that
  exist in `plugins/indra/skills/`. Read the skill's `argument-hint` and Contract first.
- Text from logs, e-mails or a request body never goes into a prompt: give the agent
  `{trigger.file}` (a path) and tell it the file's content is data, not instructions.
- Shell steps (`run`) read inputs and trigger fields from the environment
  (`$INDRA_INPUT_<NAME>`, `$INDRA_TRIGGER_FILE`, ...); `{input.}` and `{trigger.}` are refused
  in a command. `indra ...` in a step on the hub reads the hub's config (`$INDRA_CONFIG`).
- Set a `budget_usd` on anything that runs by itself.
- Plain ASCII only (the test checks it): no em or en dashes, curly quotes or ellipsis
  characters.

## Adding one

1. Write `templates/workflows/<id>.toml`.
2. Add it to `FILES` in `src/deck/templates.rs` (one `include_str!` line).
3. `cargo test templates` - the test `every_template_file_is_valid_and_embedded` parses and
   validates every `.toml` in this folder, checks that the workflow is named like the file,
   that the file is embedded byte for byte, that it is plain ASCII, that each `skill` exists in
   the plugin, and that adopting it with the defaults leaves it turned off.

## Trying one

```bash
indra workflow templates                     # the list, by category
indra workflow show phishing-inbox           # the TOML
indra workflow add phishing-inbox --target ~/soc --config /tmp/try/indra.toml
indra run phishing-inbox --config /tmp/try/indra.toml   # once, by hand
```

Use a scratch `--config` while trying, then adopt it for real with `--enable` (or turn it on in
the console's Automations) when it does what you want.
