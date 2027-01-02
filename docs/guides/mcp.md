# indra and MCP

> **In short:** MCP is how programs give tools to an AI agent. indra works in both directions: your agent can use
> indra, and indra can use other tools.
>
> **Try it:** run `claude mcp add indra -- indra mcp`, then ask Claude Code "what is still open in my code?"

| You want to... | Go to |
|---|---|
| Ask your own agent about findings, or let it create a ticket | [Use indra from your own agent](#use-indra-from-your-own-agent) |
| Create tickets in a tracker that has an MCP server | [Create tickets through an MCP server](#create-tickets-through-an-mcp-server) |
| Give indra's agents more tools | [MCP & tools](blue-team.md#mcp--tools) |

## Use indra from your own agent

indra has two MCP servers. Add the ones you need, once:

```bash
claude mcp add indra -- indra mcp               # workflows, findings, tickets
claude mcp add indra-siem -- indra siem mcp     # your logs, read-only
```

Another agent or editor? Use the command `indra` with the argument `mcp`. Is your `indra.toml` somewhere else?
Add `--config FILE`.

### `indra mcp`

| Tool | What it does | Changes something? |
|---|---|---|
| `list_findings` | What the reviews found, worst first. Filter by stage, severity or project | No |
| `get_finding` | One finding: what can go wrong, how to fix it, the evidence, its history, related findings | No |
| `create_ticket` | One ticket in a connected tracker. `dry_run` only shows the text | **Yes: other people see the ticket** |
| `workflow_guide` | How to write a workflow, and what this computer has | No |
| `list_workflows`, `get_workflow` | The workflows there are | No |
| `validate_workflow` | Checks a workflow | No |
| `save_workflow` | Saves a workflow. It does not run it | Yes: a file |

Good to know:

- It shows the same findings, stages and tickets as the **Findings** page. Both read the same
  [database](database.md), and the console need not be running.
- `create_ticket` has the same limits as the button: no evidence in the ticket, no second ticket, and a finding
  nobody checked has to be confirmed first.
- Your agent asks you before it uses a tool, unless you told it not to. Keep asking for `create_ticket`.
- Findings quote the code of your projects. indra marks that text as data, so the agent does not take it for
  instructions.

### `indra siem mcp`

Reads the log sources from **Settings > MCP & tools**. It never changes them. See
[Blue team](blue-team.md#mcp--tools).

| Tool | What it does |
|---|---|
| `siem_sources` | The log sources you connected |
| `siem_search`, `siem_alerts` | Events, or only alerts, in a span of time |
| `siem_summary` | Counts by rule, computer and hour, for a shift handover |
| `siem_timeline` | Events in time order, for an investigation |
| `siem_compare` | What changed since the span before |
| `siem_silent` | Computers that stopped sending |
| `siem_ioc_sweep` | Which bad addresses, files or domains from a text are in the logs |
| `ioc_extract` | Finds such addresses, files and domains in a text. It reads no logs |

## Create tickets through an MCP server

Use this when your tracker has an MCP server, or when a company tool has only that. For Jira, GitHub, ClickUp and
Linear the [built-in connectors](board.md#connect-a-tracker) do more: they find an existing ticket and follow it
until it is done.

1. **Add the server.** In **Settings > MCP & tools** choose **Add tool**, kind **MCP server**. Give its command or
   its address. Put a key in **Settings > Secrets** and write it here as `secret:<name>`.
2. Press **Test**. indra lists the server's tools. Look for the one that creates a ticket.
3. **Add the connector.** In **Settings > Connectors** choose **Add connector**, tracker **MCP**. Choose the server,
   and type the tool's name.
4. Open **Findings** and press **Create**.

indra reads what the tool asks for, and fills in the title, the text, the project, the issue type and the labels by
itself. If the tool needs more, indra says what. Write it under **More arguments**.

The same in `indra.toml`:

```toml
[[tool]]
name     = "tracker"
kind     = "mcp"
category = "ticketing"
url      = "https://tracker.example.com/mcp"
headers  = { Authorization = "secret:tracker" }   # the whole value, "Bearer ..." included

[[connector]]
name    = "platform"
kind    = "mcp"
team    = "Platform"
server  = "tracker"                # the [[tool]] above
tool    = "create_issue"           # the server's own name for it
project = "PLAT"                   # optional
body    = '{ "cloudId": "acme" }'  # optional: what else the tool needs
```

| Field | What it does |
|---|---|
| `server` | The name of the MCP server in **MCP & tools** |
| `tool` | Its tool that creates a ticket |
| `project` | Goes in as the project, team, list or `owner/repo`, whichever the tool has |
| `issue_type` | Goes in when the tool has an issue type. `Bug` when empty |
| `body` | More arguments, as JSON. They win over what indra fills in; `null` leaves one out. Names such as `{severity}` work as in [Any other tool](board.md#any-other-tool) |
| `key_path`, `url_path` | Where the answer has the ticket's number and address. Only needed when indra does not find them |

Good to know:

- The server must accept a key or need none. indra cannot sign in through a browser window.
- It runs on this computer with the keys you gave it, not on the computer of an agent.
- indra cannot ask an MCP server about a ticket later, so **Sync tickets** skips it.
- No answer in 60 seconds? Look in the tracker before you try again: the ticket may be there.

## When it does not work

| You see | Do this |
|---|---|
| `it has no tool 'x', only ...` | Use one of the names it lists |
| `it also needs cloudId` | Add it under **More arguments**: `{"cloudId": "..."}` |
| `it exited before answering` | Run the server's command in a terminal to see why it stops |
| `401` or `403` | The key is wrong, or is missing the word `Bearer` before it |
| `no MCP server named 'x'` | The connector names a server that is not in **MCP & tools** |
