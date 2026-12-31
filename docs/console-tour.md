# A tour of the console

The console is indra in your browser. Open it from your project's folder:

```bash
indra serve --open
```

This page goes through the menu at the top, from left to right.

## Home

Start here. It has a short checklist for new users and shows which agents are working now.

<p align="center"><img src="../assets/screenshots/overview.png" alt="The Home page" width="760"></p>

## Status

Every agent on one page, with the ones that **wait for you** first. You can answer them right there. A
number next to **Status** in the menu means somebody is waiting.

## Sessions

Each agent as a chat. Read what it did, reply to it, answer its questions, and see which files it changed.

<p align="center"><img src="../assets/screenshots/live-agents.png" alt="An agent at work: its messages, its tool calls and a question waiting for an answer" width="760"></p>

- **Stop** ends an agent.
- **Steer now** gives it a message while it works.
- **Pivot** gives it a new direction. It keeps what it learned. See [Pivoting](guides/pivoting.md).

## Run an agent

Start a new agent.

1. Say what it should do, or pick a ready-made job under **Start from**.
2. Pick the **Folder** it works in.
3. Press **Run**.

<p align="center"><img src="../assets/screenshots/launch.png" alt="The Run an agent page" width="760"></p>

Two helpful switches:

- **Work on its own branch** keeps its changes away from yours until you merge them.
- **More options** has the model, the permissions, the tools and a spending limit.

The **Plan and delegate** tab lets a strong model plan and a cheaper one build. See
[Plan and delegate](guides/plan-and-delegate.md).

## Workflows

Several steps in a row, such as review, then fix, then test.

<p align="center"><img src="../assets/screenshots/workflow.png" alt="A workflow run: three steps and how each one went" width="760"></p>

- **Workflows**: the list. Press **Run** to start one.
- **Templates**: 22 ready-made ones.
- **Automations**: the ones that start by themselves. They stay off until you turn them on.

See [Workflows and automations](guides/workflows-and-automations.md).

## Board

A to-do list that agents work on. A card goes from **To do** to **Running** to **Review**. Only you can move
it to **Done**. Cards can come from Jira, GitHub, ClickUp or Linear. See [The board](guides/board.md).

## Engagements

For testing **live** systems, with written permission. You say what may be tested and until when, and indra
checks and logs every step. See [Engagements](guides/engagements.md).

## Results

What the reviews found. Open a run to see its problems, worst first.

<p align="center"><img src="../assets/screenshots/run.png" alt="A review run and its findings" width="760"></p>

On a run's page you can:

- mark a problem as real or as a false alarm,
- **Retest** a problem after you fixed it,
- compare with an earlier run,
- send problems to Jira, GitHub, Confluence or Notion.

See [Review pull requests in the console](guides/review-loop.md).

## Knowledge

What agents remember. When an agent suggests something to remember, it waits here until **you** accept it.

<p align="center"><img src="../assets/screenshots/memory.png" alt="The memory notes, drawn as a graph" width="760"></p>

See [Memory and learnings](guides/context-and-learnings.md).

## Security

Six pages for daily security work. [The security pages](guides/console-security-pages.md) shows each one.

| Page | What it is for |
|---|---|
| **Autopilot** | Say what you want. It picks the steps |
| **Detections** | Your detection rules: do they work, what do they miss |
| **SOC** | What happened in your logs |
| **Dependencies** | Packages with known holes, and which version fixes them |
| **Reports** | Every report the skills wrote |
| **Checks** | Import scanner results, work out a CVSS score, check a run |

## More

| Page | What it is for |
|---|---|
| **Machines** | Run agents on other computers. See [Add a machine](guides/machines.md) |
| **Accounts** | The accounts agents use, and how much they used |
| **Agents**, **Skills**, **Prompts** | The instructions indra is made of. You can read and change them |
| **Graph map** | A picture of how those parts connect |
| **Marketplace** | Get skills other people made. See [Marketplace](guides/marketplace.md) |
| **Terminal** | A terminal in the browser. Only there if you started with `indra serve --shell` |
| **Tools** | Small chores: caches, metrics, installing skills |
| **Settings** | Everything you can change, including secrets, users and connected tools |

<p align="center"><img src="../assets/screenshots/settings.png" alt="The Settings page" width="760"></p>

## Is it safe?

- Only your own computer can open it, unless you change that.
- The web address holds a secret key. **Do not share it.** Whoever has it can start agents as you.
- For a team, give each person a login instead: [Users and roles](guides/users-and-roles.md).

The full list of protections is in the [security model](../tools/indra/README.md#security-model).
