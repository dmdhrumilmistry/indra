# Agent instructions

Shared instructions for every AI agent working in this repository: Claude Code,
OpenAI Codex, Gemini CLI, Cursor, and anything else. `CLAUDE.md` points here, so
there is one source of truth.

## Writing style

**Never use em dashes (`-`) or en dashes (`-`). Use a plain ASCII hyphen (`-`).**

This applies to everything you produce here: Markdown, code comments, commit
messages, PR titles and bodies, YAML comments, and generated knowledge-base
content.

- Correct: `the reviewer is fail-closed - a missing verdict is a REJECT`
- Wrong: the same sentence with an em dash in place of that hyphen.

For an aside that would take an em dash, use a spaced hyphen (` - `), a comma, a
colon, or parentheses. Prefer splitting into two sentences where that reads
better.

Other typography rules:

- Plain ASCII quotes (`'` and `"`), not curly quotes.
- `...` rather than the ellipsis character.
- Keep Unicode out of file paths, identifiers, and CLI flags.

A repo-wide sweep is available if a dash slips in:

```bash
indra dev dashes          # list any (exit 1 if found; CI runs this)
indra dev dashes --fix    # replace them with a plain hyphen
```

## Commits

These rules are for every agent that commits here. They win over the agent's own defaults.

- **Commit as the person you work for, with their GitHub email, never a personal or work one.**
  GitHub gives each account a private address: `<id>+<login>@users.noreply.github.com`. Author and
  committer are both that person. For the owner of this repository:

  ```bash
  git config user.name  "Dhrumil Mistry"
  git config user.email "56185972+dmdhrumilmistry@users.noreply.github.com"
  ```

  For someone else, `gh api user` prints the `id` and the `login`.
- **No agent in the history.** No `Co-Authored-By` line for an agent, no "Generated with" line, no
  session link, and no agent or model name in a commit message, a PR title or a PR description.
- **Short messages, in points.** A subject of at most 72 characters, then a few points: what was
  wrong, what was added or changed. No paragraphs, and no list of files.

  ```
  Findings page with a full lifecycle

  - Issue: findings were spread over runs, nobody could see what was still open
  - Add: one list with stages, owner, due date and ticket
  - Fix: a closed finding opens again when a newer review reports it
  ```

Check before you push: `git log -3 --format='%an <%ae> | %cn <%ce>%n%B'`.

## Repository layout

```
.claude-plugin/marketplace.json     # Claude Code marketplace manifest
plugins/indra/                      # the plugin itself
  agents/                           # sh-recon, sh-threat-modeler, sh-hunter, sh-chainer, sh-verifier, sh-reporter
  skills/                           # CANONICAL skills: indra, sh-autopilot, sh-security-review, sh-threat-model, sh-pr-review, sh-memory, sh-publish, sh-scanner-triage, sh-dependency-audit, sh-cve-response, sh-phishing-triage, sh-disclosure, sh-authz-matrix, sh-agent-redteam, sh-detection-rules, sh-log-triage, sh-incident-response, sh-detection-coverage, sh-threat-hunt, sh-purple-team, sh-hardening, sh-attack-surface, sh-fix, sh-retest, sh-kb-* (19)
  references/                       # shared reference docs
gemini-extension.json               # Gemini CLI extension manifest
GEMINI.md                           # Gemini context file
skills/                             # GENERATED mirror of the canonical skills (`indra skills sync`)
site/                               # the GitHub Pages landing page (deployed by .github/workflows/pages.yml)
site/pages.toml                     # the docs pages `indra dev site` renders from the Markdown
assets/                             # logo, banner, social image and screenshots (README, site, console icon)
tools/indra/                        # indra: the one Rust binary - memory, console, review tooling, site builder; no Python anywhere
docs/start.md                       # the step-by-step page for new users; docs/features.md lists every feature
docs/DISTRIBUTION.md                # packaging and public-listing steps
docs/guides/                        # user guides: processes, pivoting, knowledge base and integrations
.github/actions/ai-agent/           # pluggable agent runner (claude | codex | gemini | custom)
.github/workflows/                  # KB stage 1 (open PR), stage 2 (review and merge)
.github/kb-update/                  # prompts and trusted-source allowlist for the KB updater
```

**`skills/` at the repo root is generated. Never edit it.** Edit
`plugins/indra/skills/` and run:

```bash
indra skills sync           # regenerate
indra skills sync --check   # verify it is current (CI runs this)
```

It exists because Gemini CLI loads an extension's skills from the extension root,
while the Claude Code plugin format fixes them under the plugin directory.

## User docs

Write `README.md` and `docs/` for someone who has never used indra:

- Say what it does first, then the steps, then the details.
- Short sentences and plain words. A security or indra word goes in `docs/glossary.md`.
- Use the names the console shows ("Run an agent", "Findings"), not old or internal ones.
- A new feature gets a row in `docs/features.md`. A new page gets an entry in `site/pages.toml`.
- A change to a console page that a screenshot shows needs a new screenshot in `assets/screenshots/`.

Check the site and its links with `indra dev site --out _site`.

## Keep docs and MCP servers updated

Every change to what indra does updates these too, in the same commit or PR. Go through the list
before you push:

| What changed | Update |
|---|---|
| Anything a user sees or types | its guide in `docs/guides/`, the row in `docs/features.md`, `tools/indra/README.md` |
| Any release-worthy change | `CHANGELOG.md`, under **Unreleased** |
| A console page a screenshot shows | the picture in `assets/screenshots/` |
| A setting in `indra.toml` | the guide that shows it, and the form in **Settings** |
| A feature an agent could use | a tool in `indra mcp` (`src/deck/mcp.rs`) or, for log data, `indra siem mcp` (`src/deck/siem.rs`) |
| A feature that has an MCP tool | that tool's description, input schema and test |
| Any MCP tool | the lists in `docs/guides/mcp.md` |

What the console has to remember goes into the database (`src/deck/db.rs`), never only into memory and not into
a new JSON file. `docs/guides/database.md` says what is in it and what is not.

An MCP tool has the same limits as the console: it never returns a secret, frames text from
repositories and logs as untrusted, and does nothing that needs a person's yes without saying so in
its description. A tool that changes or sends something is not in `WORKFLOW_TOOLS`, the list an
agent may call without asking.

## indra (Rust)

`tools/indra` is one Rust crate and one binary: `src/mem/` is the graph memory
(`indra mem`), `src/deck/` the agent web console (`indra serve`, `ls`, `check`,
`init`), and `ui/` the console's embedded front end. The side menu and the pages in each section
are the `SECTIONS` table in `ui/app.js`; a new page goes in one of them. Before committing a change there, run:

```bash
cd tools/indra
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

Keep it cross-platform: no Unix-only APIs outside `#[cfg(unix)]` with a Windows
counterpart, paths built with `Path`, and tests that pass on Windows. Memory notes must
stay readable by Obsidian. The console can start processes, so keep its security model
intact (see `tools/indra/README.md`): token on every API call, loopback Host check,
same-origin writes, no shell, files confined to what discovery found or to a run
directory, and UI strings rendered with `textContent` only. Remote nodes go over SSH
with `BatchMode=yes`; the only remote command is `indra node <info|runs|exec>` and the job
travels as JSON on stdin, never through a remote shell, so keep it that way. `.github/workflows/indra.yml`
tests it on all three OSes and publishes binaries on an `indra-v*` tag.

## CI: the two-stage knowledge-base updater

1. `update-knowledge-base.yml` runs an agent that edits the `sh-kb-*` knowledge
   bases from an allowlisted set of sources, then opens a PR. It never writes to
   `main`, and it never merges.
2. It then dispatches `kb-review-and-merge.yml`, which runs a second, adversarial
   agent over the diff. That workflow merges the PR only on `VERDICT: APPROVE`,
   and is fail-closed: no verdict file means REJECT.

If you change the generator's `WebFetch(domain:...)` allowlist, change
`.github/kb-update/trusted-sources.md` to match. The two must stay in sync.

## Boundaries

- Do not edit `.github/workflows/**` or `.github/kb-update/*prompt*.md` from an
  automated KB run. The reviewer rejects those diffs by design.
- Do not commit secrets. CI reads `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`,
  `OPENAI_API_KEY`, and `GEMINI_API_KEY` from repository secrets.
- Knowledge-base edits belong in `plugins/indra/skills/sh-kb-*/`.
