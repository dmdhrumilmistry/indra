<p align="center">
  <img src="assets/banner.svg" alt="indra: security agents, graph memory, and an agent console" width="100%">
</p>

**indra** is a security harness for AI coding agents (Claude Code, Codex, Gemini CLI, opencode), and
one small binary that runs and watches them.

- **Review code.** A team of agents maps a codebase, hunts 19 classes of vulnerability, verifies each
  finding with a proof of concept, and reports to Markdown, JSON, SARIF and HTML.
- **Defend.** Skills for Sigma detection rules as code, log triage, threat hunting, incident response,
  detection coverage, hardening plans and fixes.
- **Everyday work.** Triage scanner results, audit dependencies, respond to a CVE, triage a reported
  e-mail or a researcher's report, map who can call what.
- **Run it all.** The `indra` binary: a web console for agents and security work, workflows that start
  by themselves, read-only SIEM access and graph memory.

[Website](https://dmdhrumilmistry.github.io/indra/) &middot; [Docs](https://dmdhrumilmistry.github.io/indra/docs/) &middot; [Changelog](CHANGELOG.md)

## Install

**The skills**, for your agent:

| Agent | Command |
|---|---|
| Claude Code | `/plugin marketplace add dmdhrumilmistry/indra` then `/plugin install indra@indra` |
| Gemini CLI | `gemini extensions install https://github.com/dmdhrumilmistry/indra` |
| Codex, opencode, others | clone this repository, then `indra skills install --to agents` |

**The `indra` binary** (one file; optional for reviews, needed for the console, memory and SIEM tools):

```bash
curl -fsSL https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.sh | sh    # Linux, macOS
irm https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.ps1 | iex        # Windows (PowerShell)
cargo install --locked indra                                                              # with Rust
```

Update it with `indra update`. More: [docs/install.md](docs/install.md).

## Use

Ask in plain words. `/indra` picks the right skill:

```
/indra full security review of ./api
/indra find SQLi and IDOR in src/
/indra threat model this service
review https://github.com/acme/api/pull/128
```

Or hand the whole job to the autopilot, which runs the skills in order and checks each step:

```
/sh-autopilot secure this repo
/sh-autopilot start my shift source:<siem name>
/sh-autopilot handle this alert: <what fired, on which host>
/sh-autopilot secure this repo dry-run        # print the steps, run nothing
```

Call one skill by name when you know which you want (`/sh-security-review .`, `/sh-detection-rules`,
`/sh-log-triage`, `/sh-fix`). Open the console to launch and watch agents with `indra serve --open`.

A review writes its results to `<target>/.security-harness/<run-id>/reports/`. More: [docs/usage.md](docs/usage.md).

## Remove

| What | How |
|---|---|
| Claude Code plugin | `/plugin uninstall indra@indra` then `/plugin marketplace remove indra` |
| Gemini CLI extension | `gemini extensions uninstall indra` |
| Copied skills | delete `indra` and `sh-*` from `~/.agents/skills` (there is no uninstall command) |
| The binary | `indra node leave` (if it joined a hub), `indra completions --uninstall`, then delete `~/.local/bin/indra` (Windows: `%LOCALAPPDATA%\Programs\indra`) |
| Its data | `~/.local/share/indra`, `~/.config/indra`, `~/.cache/indra` (other systems: see the link below) |
| In your repositories | `.security-harness/`, `autopilot/` and the report folders the skills you used wrote (see the link below) |

Every path and step: [docs/uninstall.md](docs/uninstall.md).

## Details

| Topic | Read |
|---|---|
| Install for every agent and platform | [docs/install.md](docs/install.md) |
| Arguments, models and cost, output | [docs/usage.md](docs/usage.md) |
| Autopilot: flows, gates, resume | [docs/guides/autopilot.md](docs/guides/autopilot.md) |
| The pipeline, what is inside, adding a class | [docs/how-it-works.md](docs/how-it-works.md) |
| Pull request review | [docs/pr-review.md](docs/pr-review.md) |
| Blue team: detections, triage, hunting, incidents | [docs/guides/blue-team.md](docs/guides/blue-team.md) |
| Scanner triage, dependencies, CVEs, phishing, disclosure, access control | [docs/guides/everyday-security-work.md](docs/guides/everyday-security-work.md) |
| The console's Security pages | [docs/guides/console-security-pages.md](docs/guides/console-security-pages.md) |
| Workflows: triggers, webhooks, templates | [docs/guides/workflows-and-automations.md](docs/guides/workflows-and-automations.md) |
| The `indra` CLI and console | [docs/cli-overview.md](docs/cli-overview.md), [tools/indra/README.md](tools/indra/README.md) |
| Writing and testing skills, repeating the benchmark | [docs/guides/writing-skills.md](docs/guides/writing-skills.md) |
| Knowledge bases and their updates | [docs/guides/knowledge-base.md](docs/guides/knowledge-base.md), [docs/knowledge-base-updates.md](docs/knowledge-base-updates.md) |
| Packaging, architecture, what is next | [docs/DISTRIBUTION.md](docs/DISTRIBUTION.md), [docs/architecture.md](docs/architecture.md), [docs/checklist.md](docs/checklist.md) |

## Scope

Reviews are static analysis of code you own or are authorized to test. Live testing happens only inside
an [engagement](docs/guides/engagements.md) with a written scope, a time window and an authorization.
The blue-team skills are read-only: they never deploy a rule, change a SIEM or take a response action.

## License

[MIT](LICENSE)
