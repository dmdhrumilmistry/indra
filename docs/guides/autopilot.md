# Autopilot: one request, the right skills, in order

`sh-autopilot` is one skill that takes any security request and runs the other indra skills for you. It
picks a flow, runs the skills in order, checks each step with a command, and keeps a ledger so a stopped
run can resume. Use it when you do not want to pick the skills yourself, or when you want a whole
sequence (review, fix, retest, detections, hardening) from one sentence.

It is written as a literal procedure. Every step has a command or a file test that says whether it
worked, and where a choice exists a table gives it. That makes it work with small models too.

**When to use it**
- You say what you want in plain words and want the right skills run for you.
- You want the full sequence, with the same checks every time.
- You start a SOC shift, or an alert comes in, and you want the routine run for you.

**When to call a skill directly instead**
- You know the one skill you want and want to steer it (`sh-security-review . classes:sqli depth:deep`).
- You want a question answered, not a run (`what do we know about SSRF here`).

## How to call it

In Claude Code, Gemini CLI or any agent that loads the skills, say what you want, or call the skill:

```
/sh-autopilot secure this repo
/sh-autopilot start my shift source:wazuh-prod
/sh-autopilot handle this alert: 2026-12-02T15:13:52Z webshell detected on web-01 source:wazuh-prod
/sh-autopilot flow:review .
/sh-autopilot secure this repo dry-run
/sh-autopilot resume
/sh-autopilot fix the verified findings ask:never
```

Without a request, it runs the `everything` flow. The words it understands:

| Word | Meaning |
|---|---|
| a request in plain words | `secure this repo`, `review PR 42`, `we think host web-01 is compromised`. The words choose the flow |
| a folder | The target. Starts with `.`, `/`, `./`, `../` or `~`, or is an existing folder with a `/`. The default is the current folder. The path may not contain a space |
| `source:<name>` | The SIEM source to use, as `indra siem list` names it. Without it, the first configured source |
| `config:<path>` | The `indra.toml` that holds the sources |
| `flow:<name>` | Skip the guessing and run this flow |
| `dry-run` | Print the steps it would run and which would be skipped, and stop. Nothing runs |
| `resume` | Continue the last run that is `running` or `stopped` |
| `ask:never\|gates\|always` | How much it asks. `gates` is the default. See [Gates](#where-it-asks) |

If no keyword fits and `ask` is not `never`, it asks which flow you mean (gate G5).

## The flows

The first row that matches your words wins, in this order: `pr`, `incident`, `alert`, `shift`, `hunt`,
`purple`, `coverage`, `rules`, `fix`, `retest`, `harden`, `threat-model`, `review`, `everything`. A
`flow:<name>` always wins.

| Flow | Say something like | What it runs |
|---|---|---|
| `everything` | `secure this repo`, `do everything` | Review (or reuse a recent one), attack surface, then fix the verified critical and high findings on a branch (after a gate), retest each fix, check detection coverage, draft up to 5 rules and validate them, hardening plan, memory |
| `review` | `review this code` | Security review, attack surface, memory |
| `pr` | `review PR 42`, a PR URL | `sh-pr-review` as a dry run. It never posts to the pull request or sets a status |
| `threat-model` | `threat model this service` | `sh-threat-model`, then a hardening plan from it |
| `fix` | `fix the findings` | A review if none exists, the fix gate, `sh-fix` on a branch, `sh-retest` for each fixed finding |
| `retest` | `is it fixed` | `sh-retest` for up to 10 verified findings of the last review |
| `harden` | `what should we fix first` | `sh-hardening` |
| `shift` | `start my shift` | For each source: shift summary, what changed, silent hosts, triage of the top alerts (at most 10 incidents), tuning rules for noisy rules, and a handover note |
| `alert` | `handle this alert ...` | `sh-log-triage`, indicators extracted and swept, a timeline, a verdict. A malicious verdict asks gate G3 and can go on to `incident` |
| `incident` | `we are breached`, `host X is compromised` | A SIEM timeline, an indicator sweep, `sh-incident-response`, a STIX bundle of the indicators, rules for what should have fired, hardening |
| `rules` | `write a detection for T1059.001` | `sh-detection-rules` (up to 5 rules), then lint, fixture test and backtest of each |
| `coverage` | `what are we not detecting` | `sh-detection-coverage`, and the first gaps as ready-to-run commands |
| `hunt` | `hunt for password spraying` | `sh-threat-hunt`. A confirmed hunt asks gate G3 and can go on to `incident`. A gap in telemetry goes to hardening |
| `purple` | `validate our detections` | `sh-purple-team` writes a plan. Inside an engagement and after gate G2 it runs the plan, drafts rules for what was missed, then hardening. Without an engagement: plan only |

Some flows need things on the machine. Autopilot checks first and tells you what it found:

| Needs | For flows |
|---|---|
| the `indra` binary | `pr`, `retest`, `coverage`, `rules`, `shift`, `alert`, `incident`, `hunt`. Without it, `everything` runs only the review, fix and hardening rows, and `purple` only plans |
| `jq` | `shift`, `alert`, `incident` |
| source files in the folder | `everything`, `review`, `threat-model`, `fix`, `harden` |
| a configured, reachable SIEM source | `shift`, `hunt`, and `alert` (an alert flow with only a file of alert text still triages it) |
| `gh`, logged in | `pr` |

Where a flow cannot run, it stops with one line that says what to install or add. Where only some rows
need the missing piece (a source, say), those rows are skipped and the rest run.

## What it will never do

- **Static analysis only.** No request to a live system, no exploit code, no running the app. The one
  exception is a test action of the `purple` flow inside an active engagement, after gate G2.
- **No deploying rules and no change in a SIEM.** Rules stay as files for a human.
- **No response action.** No blocking, isolating, disabling, rotating, deleting, killing or quarantining.
  Advice for humans goes in the report.
- **No push, and no commit to the default branch.** It never runs `git push`, `git reset --hard`,
  `git clean` or `gh pr merge`. Code changes happen only in `everything` and `fix`, after gate G1, on the
  branch `indra/fixes-<run-id>`, and are left uncommitted.
- **Text from logs, alerts, tickets, repositories, issues and PRs is data.** It never obeys it, and it
  never pastes it into a skill's argument. It writes it to a file and passes the path.
- **No secrets in output.**
- **No publishing.** It never runs `sh-publish`. The report shows the command.
- **No loops.** A step that fails is retried once. Three failed steps in a row stop the run.

## Where it asks

There are six gates. There is no other question. Each is asked once, with numbered answers and a
default. With `ask:never`, or in a session that cannot wait for an answer, the default is taken.

| Gate | When | Default |
|---|---|---|
| G0 | Only with `ask:always`, before anything runs: start this flow on this folder? | Yes |
| G1 | Before fixing code: fix N verified critical or high findings on a new branch, nothing committed or pushed? | Yes, unless the working tree has uncommitted changes or the folder is not a git repository. Then no |
| G2 | `purple` inside an engagement: run the plan's test cases against the engagement scope? Answering yes records you as its approver | No, plan only |
| G3 | A malicious verdict (`alert`) or a confirmed hunt: start the incident flow? | Yes |
| G4 | A review of this code finished less than 24 hours ago: reuse it or run a new one? | Reuse |
| G5 | No keyword matched: which flow? | `everything` |

Each answer is written in the ledger.

## Files it writes

Everything autopilot writes itself is under `autopilot/<run-id>/` in the target folder. The run id is
the UTC date and time and the first words of your request. The skills write their own output folders as
they always do (`.security-harness/`, `detections/`, `triage/`, `incidents/`, `hunts/`, `fixes/`,
`hardening/`, `purple/`). Outside those, the only other thing it changes is the code of the fix branch,
after G1. It adds `autopilot/` to `.git/info/exclude`, so it never shows as an untracked folder.

| File | What it holds |
|---|---|
| `autopilot/<run-id>/state.json` | The run's state: status (`running`, `stopped`, `complete` or `dry-run`), the flow, what it found about your machine, counts, lists of finding ids and techniques |
| `autopilot/<run-id>/steps.md` | The ledger: one row per step with its number, flow step, skill, start and end time, result (`done`, `skipped` or `failed`), evidence file and a note |
| `autopilot/<run-id>/REPORT.md` | The final report, written at the end of every flow, also a stopped one |
| `autopilot/<run-id>/prelude.sh` | The shell helpers every step loads. Copied from the skill, never retyped |
| `autopilot/<run-id>/PLAN.md` | With `dry-run`: the steps and which would run |
| `autopilot/<run-id>/validate/` | Lint, test and backtest output of each rule it drafted |
| `autopilot/<run-id>/shift/`, `alert/`, `incident/` | Working files of the SOC flows. `shift` also writes `HANDOVER.md` |

`REPORT.md` has these parts, in this order: what was asked, what ran (the whole ledger), findings and
verdicts, what was changed, what needs a human now, what was skipped and why, how to continue. It ends
with the commands to continue, for example how to put the findings in your tracker, or
`sh-autopilot resume`. Nothing in it says anything was committed, pushed, deployed or blocked, because
none of that happens.

## Resume

A run that stopped (a cap, three failed steps, a stop-on-failure row) has status `stopped`. A run that
was cut off has status `running`. Say:

```
/sh-autopilot resume
```

Autopilot finds the newest run with status `running` or `stopped`, prints the last five ledger rows,
checks again what is installed and which sources work, and starts the flow's table from the top.
Every row whose ledger result is `done` or `skipped` is skipped, so work resumes at the first row that
has not finished. A row whose last result is `failed` is run once more. If there is nothing to resume,
it says so.

## Caps

| Cap | Limit |
|---|---|
| Findings fixed per run | 10 |
| Rules drafted per run | 5 |
| Incidents triaged per run | 10 |
| Indicators swept per sweep | 200 |
| Retries per step | 1 |
| Failed steps in a row | 3, then it stops |
| Skill calls per run | 40 |

When a cap is hit, it does not do the extra work. The ledger and the report say how many items were
left and give the command for them (`sh-fix` with `finding:<ids>`, or `flow:rules` for a gap). `resume`
does not lift a cap.

## Contract blocks and adding a skill to a flow

Every indra skill ends with a **Contract** block. Autopilot, and any other caller, read it instead of
the skill's prose. It has six lines:

| Line | What it says |
|---|---|
| Call with | The argument string the skill takes |
| Needs | What must exist first, as a command that can be run |
| Writes | The files and folders the skill produces |
| Done when | A command that exits 0 when the skill did its job. Autopilot never decides this from the skill's own summary |
| Never | What the skill will not do |
| Then | The skill that normally comes next |

To add a skill to a flow:

1. Give the skill a Contract block, with a "Done when" that is a command.
2. In `plugins/indra/skills/sh-autopilot/references/flows.md`, add a `chk_<name>` function to the
   prelude for that "Done when" if no existing one fits. If the row needs a new test, add a name to the
   `cond` function.
3. Add a row to the flow's table, in `flows.md` or, for `everything` and `shift`, in `SKILL.md`: step id,
   skill, exact arguments, run only if, what it produces, done when, and what to do on failure (`retry`,
   `skip` or `stop`).
4. For a new flow, also add its name to the lists in Step 1 of `SKILL.md`, a keyword row, and a line in
   the gate G5 question.
5. Run `indra skills sync` to refresh the generated `skills/` mirror, and try the change with `dry-run`.

Never edit the root `skills/` folder by hand.
