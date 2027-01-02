# A tour of the console

The console is indra in your browser. Open it from your project's folder:

```bash
indra serve --open
```

The menu is on the left. Each part of it has a few pages, shown as tabs at the top. This page goes through
the menu from top to bottom.

- **Search** (or <kbd>Ctrl</kbd> + <kbd>K</kbd>) finds any page, finding, session or skill by name.
- **Help**, at the bottom left, shows how to start and explains words.

## The first time

The console asks what you want to do: check your code, review a pull request, sort scanner results, or just
look around. It then asks for the folder and starts the work. You can skip it, and **Help** brings it back.

<p align="center"><img src="../assets/screenshots/welcome.png" alt="The welcome page: what do you want to do first?" width="760"></p>

## Home

What needs you now: an agent that waits for an answer, the worst open findings, and what is running. New
users also get a short checklist. It ticks itself off, and you can hide it.

<p align="center"><img src="../assets/screenshots/overview.png" alt="The Home page" width="760"></p>

## Run an agent

The big button. Start a new agent:

1. Say what it should do, or pick a ready-made job under **Start from**.
2. Pick the **Folder** it works in.
3. Press **Run**.

<p align="center"><img src="../assets/screenshots/launch.png" alt="The Run an agent page" width="760"></p>

Two helpful switches:

- **Work on its own branch** keeps its changes away from yours until you merge them.
- **More options** has the model, the permissions, the tools and a spending limit.

The **Plan and delegate** tab lets a strong model plan and a cheaper one build. See
[Plan and delegate](guides/plan-and-delegate.md).

## Findings

Every problem the reviews found, once, and what happens to it until it is closed. The number in the menu
is how many are new.

<p align="center"><img src="../assets/screenshots/findings.png" alt="The Findings page: the stages, the list, and one finding with how to fix it" width="760"></p>

A finding goes from **New** to **Confirmed**, **In progress**, **To verify** and **Closed**. You can give it
an owner and a due date, start an agent that fixes it, and create a ticket for the team. See
[Track findings](guides/findings.md).

| Tab | What it is for |
|---|---|
| **Findings** | The list |
| **Review runs** | Each time a review ran: its steps, the attack surface, the threat model and its files |
| **Reports** | Every report the skills wrote |
| **Checks** | Import scanner results, work out a CVSS score, check a run |

<p align="center"><img src="../assets/screenshots/run.png" alt="A review run and its findings" width="760"></p>

## Agents

A number here means an agent **waits for you**.

- **Live**: every agent on one page, the waiting ones first. You can answer them right there.
- **Sessions**: each agent as a chat. Read what it did, reply to it, and see which files it changed.
- **Board**: a to-do list that agents work on. A card goes from **To do** to **Running** to **Review**. Only
  you can move it to **Done**. Cards can come from Jira, GitHub, ClickUp or Linear. See
  [The board](guides/board.md).

<p align="center"><img src="../assets/screenshots/live-agents.png" alt="An agent at work: its messages, its tool calls and a question waiting for an answer" width="760"></p>

In a session:

- **Stop** ends an agent.
- **Steer now** gives it a message while it works.
- **Pivot** gives it a new direction. It keeps what it learned. See [Pivoting](guides/pivoting.md).

## Automate

- **Autopilot**: say what you want. It picks the steps. See [Autopilot](guides/autopilot.md).
- **Workflows**: several steps in a row, such as review, then fix, then test. **Templates** has 22 ready-made
  ones. **Automations** start by themselves, and stay off until you turn them on. See
  [Workflows and automations](guides/workflows-and-automations.md).

<p align="center"><img src="../assets/screenshots/workflow.png" alt="A workflow run: three steps and how each one went" width="760"></p>

## Security

For daily security work. [The security pages](guides/console-security-pages.md) shows each one.

| Tab | What it is for |
|---|---|
| **Detections** | Your detection rules: do they work, what do they miss |
| **SOC** | What happened in your logs |
| **Dependencies** | Packages with known holes, and which version fixes them |
| **Engagements** | Tests of **live** systems, with written permission. indra checks and logs every step. See [Engagements](guides/engagements.md) |

## Knowledge

What agents remember. When an agent suggests something to remember, it waits here until **you** accept it.

<p align="center"><img src="../assets/screenshots/memory.png" alt="The memory notes, drawn as a graph" width="760"></p>

See [Memory and learnings](guides/context-and-learnings.md).

## Library

| Tab | What it is for |
|---|---|
| **Agents**, **Skills**, **Prompts** | The instructions indra is made of. You can read and change them |
| **Graph map** | A picture of how those parts connect |
| **Marketplace** | Get skills other people made. See [Marketplace](guides/marketplace.md) |

## Settings

| Tab | What it is for |
|---|---|
| **Settings** | Everything you can change, including secrets, users, ticket trackers and connected tools |
| **Machines** | Run agents on other computers. See [Add a machine](guides/machines.md) |
| **Accounts** | The accounts agents use, and how much they used |
| **Tools** | Small chores: caches, metrics, installing skills |
| **Terminal** | A terminal in the browser. Only there if you started with `indra serve --shell` |

<p align="center"><img src="../assets/screenshots/settings.png" alt="The Settings page" width="760"></p>

## Is it safe?

- Only your own computer can open it, unless you change that.
- The web address holds a secret key. **Do not share it.** Whoever has it can start agents as you.
- For a team, give each person a login instead: [Users and roles](guides/users-and-roles.md).

The full list of protections is in the [security model](../tools/indra/README.md#security-model).
