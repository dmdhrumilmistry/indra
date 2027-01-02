<p align="center">
  <img src="assets/banner.svg" alt="indra: security agents, graph memory, and an agent console" width="100%">
</p>

**indra is a team of AI security helpers for your code.** You say what you want in plain words. They find
problems, double-check them, and tell you how to fix them. You watch it all in your browser.

It works with Claude Code, Codex, Gemini CLI and opencode.

<p align="center"><a href="docs/start.md"><b>New here? Start with this page: it goes step by step.</b></a></p>

<p align="center">
  <img src="assets/screenshots/run.png" alt="A finished review in the console: its stages and the problems it found" width="820">
</p>

## Get going in 3 steps

**1. Give your agent the skills.** In Claude Code, type:

```
/plugin marketplace add dmdhrumilmistry/indra
/plugin install indra@indra
```

**2. Install the indra program.** In a terminal, paste one line:

```bash
curl -fsSL https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.sh | sh    # Mac, Linux
irm https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.ps1 | iex        # Windows (PowerShell)
```

**3. Go to your code and ask.** Type this in Claude Code:

```
/indra check this project for security problems
```

Or do it with the mouse: run `indra serve --open` in your project's folder and click **Run an agent**.

Codex, Gemini CLI or another agent? See [Install](docs/install.md).

## What can it do?

| I want to... | Type this in your agent | Or click in the console |
|---|---|---|
| Let indra pick the steps | `/sh-autopilot secure this repo` | **Automate > Autopilot** |
| Check my code | `/sh-security-review .` | **Run an agent** |
| Check a pull request | `/sh-pr-review <link> --dry-run` | **Automate > Workflows > pr-review** |
| Fix what it found | `/sh-fix` | **Automate > Workflows > fix-and-retest** |
| Follow each problem until it is fixed, with tickets for the team | | **Findings** |
| Find packages with known holes | `/sh-dependency-audit .` | **Security > Dependencies** |
| Sort scanner results from false alarms | `/sh-scanner-triage scans/ .` | **Findings > Checks** |
| Check a strange e-mail | `/sh-phishing-triage mail.eml` | **Security > SOC > E-mail** |
| See what happened in my logs | `/sh-log-triage` | **Security > SOC** |
| Test my own AI agent | `/sh-agent-redteam ./bot` | **Automate > Autopilot** |
| Run work every night | | **Automate > Workflows > Templates** |
| Run agents on other computers | | **Settings > Machines** |

That is a small part. [Everything indra can do](docs/features.md) is on one page.

## Is it safe?

- It reads your code. It changes code only when you ask it to fix something, and it does not push.
- It only **reads** your logs. It never blocks, deletes or changes anything there.
- It does not touch live systems, unless you set up an [engagement](docs/guides/engagements.md) with written
  permission.
- Only check code you own or have permission to check.

A review uses your AI plan or API credit. [Spend less](docs/usage.md#spend-less) shows how to keep it small.

## Read more

| I want to... | Read |
|---|---|
| Do my first check, step by step | [Start here](docs/start.md) |
| See every feature | [What can indra do?](docs/features.md) |
| Know what each button does | [A tour of the console](docs/console-tour.md) |
| Look up a command | [Commands](docs/cli-overview.md) |
| Look up a word | [Words explained](docs/glossary.md) |
| Fix a problem with indra | [When something goes wrong](docs/troubleshooting.md) |
| Remove indra | [Uninstall](docs/uninstall.md) |
| See how it works inside | [How it works](docs/how-it-works.md) |
| Help build indra | [Writing skills](docs/guides/writing-skills.md), [Architecture](docs/architecture.md), [AGENTS.md](AGENTS.md) |

All of it is also on the [website](https://dmdhrumilmistry.github.io/indra/docs/). What is new is in the
[changelog](CHANGELOG.md).

## License

[MIT](LICENSE)
