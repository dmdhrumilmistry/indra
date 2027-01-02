# What can indra do?

Find what you want in the left column, then do what the middle column says.

There are three places to type or click:

- **In your agent**: open Claude Code in your project and type the line that starts with `/`.
- **In the console**: run `indra serve --open` and use the menu on the left.
- **In the terminal**: type the line that starts with `indra`.

Not sure which one to pick? Say it in plain words with `/indra`, or let
[Autopilot](guides/autopilot.md) choose the steps:

```
/indra check this project for security problems
/sh-autopilot secure this repo
```

## Find problems in code

| I want to... | Do this | Learn more |
|---|---|---|
| Check a whole project | `/sh-security-review .` | [Check your code](usage.md) |
| Check one pull request | `/sh-pr-review <link to the PR>` | [Pull requests](pr-review.md) |
| Look for one kind of problem | `/indra find SQL injection in src/` | [Check your code](usage.md) |
| Think about what could go wrong, before or after building | `/sh-threat-model .` | [Check your code](usage.md#think-about-threats-first) |
| See what an attacker can reach | Console: **Findings > Review runs**, open a run, **Attack surface** | [Attack surface](guides/attack-surface.md) |
| List who can call each route | `/sh-authz-matrix .` | [Access-control matrix](guides/everyday-security-work.md#access-control-matrix) |
| Test an AI agent or chatbot I own | `/sh-agent-redteam ./bot` | [Red-team an AI agent](guides/everyday-security-work.md#red-team-an-ai-agent) |

## Fix problems

| I want to... | Do this | Learn more |
|---|---|---|
| See everything that is still open | Console: **Findings** | [Track findings](guides/findings.md) |
| Give a finding an owner and a due date | Console: **Findings**, open it, **Change** | [Track findings](guides/findings.md#give-it-to-somebody) |
| Create a ticket for the team that fixes it (Jira, GitHub, ClickUp, Linear, an MCP server or your own tool) | Console: **Findings**, **Create** | [Create tickets](guides/findings.md#create-tickets) |
| Ask your own agent about findings, or let it create tickets | `claude mcp add indra -- indra mcp` | [indra and MCP](guides/mcp.md) |
| Fix what a review found | `/sh-fix` | [Fix what was found](usage.md#fix-what-was-found) |
| Check that a fix worked | `/sh-retest` | [Retest a finding](guides/review-loop.md#retest-a-finding) |
| Know what to fix first | `/sh-hardening` | [Blue team](guides/blue-team.md) |
| Send findings to Jira, GitHub, Confluence or Notion | `/sh-publish` | [Publish findings](guides/knowledge-base.md) |

## Do everyday security jobs

| I want to... | Do this | Learn more |
|---|---|---|
| Sort real scanner results from false alarms | `/sh-scanner-triage scans/ .` | [Scanner triage](guides/everyday-security-work.md#scanner-triage) |
| Find old packages with known holes | Console: **Security > Dependencies** | [Dependency audit](guides/everyday-security-work.md#dependency-audit) |
| Know if a new CVE affects us | `/sh-cve-response CVE-2026-32597 .` | [CVE response](guides/everyday-security-work.md#cve-response) |
| Check a strange e-mail | `/sh-phishing-triage inbox/mail.eml` | [Phishing triage](guides/everyday-security-work.md#phishing-triage) |
| Answer someone who reported a bug to us | `/sh-disclosure triage report.txt` | [Disclosure](guides/everyday-security-work.md#disclosure) |

## Watch logs and catch attacks

These only **read** your logs. They never block, delete or change anything. Connect your logs first:
[MCP & tools](guides/blue-team.md#mcp--tools).

| I want to... | Do this | Learn more |
|---|---|---|
| See what happened today | Console: **Security > SOC** | [Security pages](guides/console-security-pages.md#soc) |
| Look into an alert | `/sh-log-triage` | [Blue team](guides/blue-team.md) |
| Plan what to do after a break-in | `/sh-incident-response` | [Blue team](guides/blue-team.md) |
| Search for hidden attackers | `/sh-threat-hunt` | [Blue team](guides/blue-team.md) |
| Write a rule that catches an attack | `/sh-detection-rules` | [Detection as code](guides/blue-team.md#detection-as-code-indra-detect) |
| Find attacks my rules would miss | `/sh-detection-coverage` | [Blue team](guides/blue-team.md) |
| Test that my rules work | `/sh-purple-team` | [Blue team](guides/blue-team.md) |

## Run and watch AI agents

All of these are in the console.

| I want to... | Click | Learn more |
|---|---|---|
| Start an agent | **Run an agent** | [Agents at work](guides/processes.md) |
| Answer agents that wait for me | **Agents** | [Console tour](console-tour.md) |
| Talk to an agent, or see what it changed | **Agents > Sessions** | [Agents at work](guides/processes.md) |
| Send an agent in a new direction | **Pivot**, on the agent's page | [Pivoting](guides/pivoting.md) |
| Keep a to-do list that agents work on | **Agents > Board** | [The board](guides/board.md) |
| Run several steps in order | **Automate > Workflows** | [Workflows](guides/workflows-and-automations.md) |
| Start work by itself, such as every night | **Automate > Workflows**, **Templates** | [Workflows](guides/workflows-and-automations.md#templates) |
| Let a strong model plan and a cheap one build | **Run an agent > Plan and delegate** | [Plan and delegate](guides/plan-and-delegate.md) |
| Use a free model on my own computer | `indra claude -m qwen3-coder --pull` in the terminal | [Local models](guides/local-models.md) |
| Run agents on another computer | **Settings > Machines** | [Add a machine](guides/machines.md) |
| Test a live system, with written permission | **Security > Engagements** | [Engagements](guides/engagements.md) |

## Remember what was learned

| I want to... | Do this | Learn more |
|---|---|---|
| See what agents remember | Console: **Knowledge** | [Memory](guides/context-and-learnings.md) |
| Bring in notes from Obsidian, Notion or a wiki | `indra mem import` | [Knowledge base](guides/knowledge-base.md#import) |
| Back up everything the console knows | `indra db backup my-backup.db` | [Where indra keeps its data](guides/database.md) |

## Share indra with a team

| I want to... | Do this | Learn more |
|---|---|---|
| Give each person a login | `indra user add alice` | [Users and roles](guides/users-and-roles.md) |
| Install skills others made | Console: **Library > Marketplace** | [Marketplace](guides/marketplace.md) |
| Run the console on a server | `docker run`, a Kubernetes file, or a Helm chart | [Docker and Kubernetes](guides/docker-and-kubernetes.md) |
| Set up many computers at once | Console: **Settings > Machines**, **Add many machines** | [MDM](guides/mdm.md) |

## What indra will not do by itself

- It does not push code or merge pull requests.
- It does not block, delete or change anything in your log system.
- It does not touch a live system unless you set up an [engagement](guides/engagements.md) with written
  permission.

One thing to know: `/sh-pr-review` **does** post its comments on the pull request. Add `--dry-run` to
look first.
