# CLAUDE.md

Instructions for Claude Code in this repository.

**See [AGENTS.md](./AGENTS.md) for the full set.** It is the single source of truth
and is shared with Codex, Gemini CLI, and every other agent that works here.

## Commits

- Author and committer: the user's **GitHub email**
  (`56185972+dmdhrumilmistry@users.noreply.github.com` for the owner), never a personal or work one.
- **No Claude or other agent affiliation** anywhere in a commit or PR: no `Co-Authored-By`, no
  "Generated with", no session link, no model name.
- Messages are very short and in points: what was the issue, what was added or fixed.

[AGENTS.md](./AGENTS.md#commits) has the commands and an example.

## Keep the docs and the MCP servers updated

A change is not done until both say what the code does, in the same commit or PR:

- **Docs**: the guide in `docs/`, `docs/features.md`, `CHANGELOG.md`, and the screenshots of a changed page.
- **MCP servers**: `indra mcp` and `indra siem mcp`. A feature an agent can use gets a tool there, a
  changed one gets its description, inputs and test changed, and `docs/guides/mcp.md` lists every tool.

[AGENTS.md](./AGENTS.md#keep-docs-and-mcp-servers-updated) has the list to go through.

## The one rule that is easiest to break

**Never use em dashes or en dashes. Use a plain ASCII hyphen (`-`).**

This covers Markdown, code comments, commit messages, PR titles and bodies, YAML
comments, and anything written into the `sh-kb-*` knowledge bases. Where an em dash
would fit, use a spaced hyphen (` - `), a comma, a colon, parentheses, or two
sentences.
