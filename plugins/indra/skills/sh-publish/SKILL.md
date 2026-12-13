---
name: sh-publish
description: "Publish an indra review's findings to the team's tools: Jira issues, Confluence pages, GitHub issues or Notion pages, through their official MCP servers. Use when the user asks to 'file these in Jira', 'open GitHub issues for the findings', 'put the report in Confluence/Notion', 'track these findings', or 'sync findings to <tool>'. Builds a de-duplicated, secret-free plan with `indra publish plan` and creates nothing without the user's confirmation. For bringing Obsidian, Notion or GitHub-wiki knowledge INTO indra memory, use `indra mem import` instead (see the sh-memory skill)."
argument-hint: "[jira|github|confluence|notion] [run dir, default: the latest run] [min severity, default: medium]"
allowed-tools: Read, Bash
---

# Publish findings

You put a review's findings where the team works: one ticket or page per finding, no duplicates on a
re-run, nothing secret. **You create nothing until the user says yes to the exact list.**

## Quick start

```
file the findings in Jira project SEC
open GitHub issues for the high and critical findings
put the latest review in Confluence under the Security space
```

You show the destination and the titles, wait for a yes, then create or update the items and list their
links.

## Steps

1. **Pick the destination** from the user's words: `jira`, `github`, `confluence` or `notion`. Not
   stated: ask once which of the four.
2. **Check its tools are connected.** Look at the tools you have for that product's MCP server. Not
   there: show the row of table A, and stop.
3. **Build the plan:**

   ```bash
   RUN="<target>/.security-harness/$(cat <target>/.security-harness/latest)"     # or the run dir given
   indra publish plan "$RUN" --to <jira|github|confluence|notion> --min-severity medium
   ```

   Other options: `--status verified` (default; add `needs-runtime` to include those), `--max 25`
   (default; the plan says how many were held back). The output is JSON: `records[]` with `title`,
   `body_markdown`, `labels`, `severity`, `fingerprint`, `dedupe_query` (Jira also `priority`); for
   Confluence and Notion also one `page` per run.
   If the command refuses because a finding's text holds a secret: do not work around it. Tell the
   user which finding, and continue without it only if they agree.
4. **Show the user and wait.** Print: the destination (project, repository, space or parent page: ask
   for it if not given), the number of records, the number held back, and every title. Then ask:
   "Create these? (yes / no)". Anything other than a clear yes: stop.
5. **For each record, search before creating.** Table B gives the search and the action. Use only
   fields from the plan. Never add `evidence`, `payload`, `poc`, `data_flow`, code from the target,
   hostnames or customer data.
6. **Remember the link** (skip when the run is not in memory):

   ```bash
   indra mem --vault "<target>/.security-harness/memory" append "fp-<fingerprint>" -- "- tracked in: <url>"
   ```

7. **Report three lists with links:** created, updated or commented, skipped (with the reason).

## Decision tables

### A. Connecting a destination (the user runs this, then `/mcp` to sign in)

| Destination | Command |
|---|---|
| Jira, Confluence | `claude mcp add --transport http atlassian https://mcp.atlassian.com/v2/mcp` |
| Notion | `claude mcp add --transport http notion https://mcp.notion.com/mcp` |
| GitHub | `claude mcp add --transport http github https://api.githubcopilot.com/mcp/ -H "Authorization: Bearer <a fine-grained token with Issues: write>"` |

Endpoints change: if one fails, point the user to the provider's current documentation. Never ask for,
store or print a token yourself.

### B. Search, then create or update

| Destination | Search for | Found | Not found |
|---|---|---|---|
| Jira | the record's `dedupe_query` in the project (JQL `text ~ "<fingerprint>"`) | Add a comment: "Seen again in <run id>" | Create an issue: `title`, `body_markdown` as description, `jira.issue_type`, `jira.priority`, `labels` |
| GitHub | `dedupe_query` in the repository's issues | Add a comment: "Seen again in <run id>" | Create an issue: `title`, `body_markdown`, `labels` (only labels that exist, unless the user agreed to new ones) |
| Confluence | the page's `dedupe_query` in the space | Update that page | Create the page under the parent the user named |
| Notion | the page's `dedupe_query` | Update that page | Create the page under the parent page or database the user named |

Every record's body ends with the line `indra-fingerprint: <id>`. That line is what the search finds.
Keep it unchanged.

## Never

- Never create or change anything before the explicit yes of step 4.
- Never close, reassign or edit issues or pages that are not in the plan.
- Never publish more than the plan holds.

## Check your work

- `indra publish plan "$RUN" --to <destination>` exited 0.
- The number of items created plus updated plus skipped equals the number of records shown in step 4.
- Every created item has a link in your final list.

## If something fails

| Symptom | Do |
|---|---|
| `verified.jsonl` missing or `latest` missing | There is no finished review: say so and suggest `sh-security-review` |
| The plan has 0 records | Nothing at or above the severity: say so; offer `--min-severity low` |
| A create call fails (permission, unknown project) | Stop creating; list what was created so far and the error text |
| The search tool is not available for the destination | Do not create blind: tell the user duplicates cannot be ruled out and ask whether to go on |

An indra memory vault is already an Obsidian vault: open `<target>/.security-harness/memory` in Obsidian,
no publishing step needed.

## Contract (for sh-autopilot and other callers)

- **Call with:** `[jira|github|confluence|notion] [<run dir, default: the latest run>] [<min severity, default medium>]`
- **Needs:** the destination's MCP server connected (its tools are listed in the session), `command -v indra`, and `test -s <run dir>/verified.jsonl`.
- **Writes:** nothing on disk except an appended memory line per item (`indra mem --vault <target>/.security-harness/memory append ...`); it creates or updates items in the destination only after an explicit yes.
- **Done when:** `indra publish plan <run dir> --to <destination>` exits 0 and prints the plan; the items exist only after the user confirmed the list.
- **Never:** never creates anything without an explicit yes, never publishes `evidence`, `payload`, `poc`, `data_flow`, code or secrets, never edits unrelated issues or pages.
- **Then:** nothing.
