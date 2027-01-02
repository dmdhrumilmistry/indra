# The board and trackers

> **In short:** A to-do list. You write a card, an agent does the work, and you decide when it is done.
>
> **Try it:** in the console open **Agents > Board**, add an item and press **Run**.

The **Board** page holds work for agents in five columns: **To do**, **Running**, **Review**,
**Done** and **Failed**. An item is generic (a title, details, and how to run it), so the board
works for security reviews, fixes, research or anything else an agent can do.

<p align="center"><img src="../../assets/screenshots/board.png" alt="The Board page with three items in To do" width="760"></p>

```text
 To do --Run--> Running --agent finishes--> Review --you accept--> Done
                       \--agent fails-----> Failed
```

- **Run** starts an agent on the item with a [profile](../../tools/indra/README.md#profiles)
  (model, permission mode, tools), on a node and in a target directory. The item's title and
  details become the agent's prompt.
- When the agent finishes, the item moves to **Review** with the agent's result attached, or to
  **Failed**. Moving an item to **Done** is always a person's decision: drag it there.
- Items can be dragged between any columns except Running, which only Run can enter.
- The agent's process page has everything else: its live feed, its tool requests waiting for
  approval, and controls to change its mode or model.
- **Edit** changes an item's title, details, labels, profile and target (an item from a tracker
  keeps its link; the tracker itself is not edited). **Remove from board** deletes it here only.
- **Export** downloads the board's items as JSON; **Import file** adds items from such a file
  (a list of objects with at least a `title`), for example to move work between consoles.

## Several boards

Keep separate work apart: a board per team, project, engagement or tracker. The tabs above the
columns switch boards (the console remembers the last one), and the counts show how many items
each holds.

- **+ New board** adds one; **Board settings** renames the current board, describes it, and picks
  the trackers it imports from. Each tracker feeds one board; a tracker no board has ticked feeds
  the first one.
- New items, **Import file** and **Export** work on the board you are looking at, and an item's
  **Edit** form can move it to another board.
- **Delete board** moves its items to another board or deletes them with it (their tracker
  items are not touched). The first board cannot be deleted, only renamed, and a board with an
  agent at work on one of its items cannot be deleted until that agent stops.
- Boards live with the board's items in the console's data directory (`board.json`); items from
  before boards existed are on the first board.

## Connect a tracker

**Settings > Connectors** adds Jira, GitHub Issues, ClickUp, Linear or your own tool. The same connector also
[creates tickets from findings](findings.md#create-tickets). On the board, a connector imports matching items
into To do, and reports each move back to the tracker: a comment when an agent starts, a comment
with the agent's result when it finishes, and the tracker state you map to each column.

1. Create an API token in the tracker (below) and add it in **Settings > Secrets**, scoped to the
   connector as `connector:<name>`. The connector refers to it as `secret:<name>`; a token written
   into `indra.toml` itself is refused.
2. Add the connector, map the columns to states, and pick the profile, node and target its items
   run with.
3. Press **Import from <name>** on the Board, or set **Import every N minutes**. With **Start an
   agent on each new item**, imported items run on their own, as many at a time as the node allows.

```toml
[[connector]]
name    = "jira"
kind    = "jira"
url     = "https://acme.atlassian.net"
email   = "you@acme.com"
project = "SEC"
query   = "labels = agent"              # extra JQL
token   = "secret:jira"
profile = "worker"
target  = "~/code/api"
states  = { running = "In Progress", review = "In Review", done = "Done" }

[[connector]]
name    = "issues"
kind    = "github"
project = "acme/api"                     # owner/repo
query   = "agent"                        # a label
token   = "secret:github"
states  = { running = "in-progress", review = "needs-review", done = "closed" }

[[connector]]
name         = "clickup"
kind         = "clickup"
project      = "901234567"               # list id
query        = "to do, ready"            # statuses to import
token        = "secret:clickup"
poll_minutes = 10
auto_run     = true
states       = { running = "in progress", review = "review", done = "complete" }
```

| Tracker | Token | States |
|---|---|---|
| Jira Cloud | an API token from your Atlassian account, with the account's email | workflow status names; indra picks the transition that leads there |
| GitHub Issues | a fine-grained token with Issues: read and write on the repository | a label, or `open` / `closed` |
| ClickUp | a personal API token (`pk_...`) | status names of the list |
| Linear | a personal API key (`lin_api_...`); project is the team key (ENG), the filter a label | workflow state names of the team (Todo, In Review, Done) |

### For tickets made from findings

These fields matter when you press **Create ticket** on the [Findings](findings.md) page:

| Field | What it does |
|---|---|
| `team` | The name people see under **Send to**. It also becomes the finding's owner |
| `issue_type` | Jira and MCP: the type of a new ticket. `Bug` when empty |
| `labels` | Put on every new ticket, such as `["appsec"]` |

### Any other tool

`kind = "custom"` posts each new ticket as JSON to an address: a service desk, a chat webhook, an automation
tool, or something you wrote.

```toml
[[connector]]
name     = "desk"
kind     = "custom"
team     = "Platform"
url      = "https://desk.example.com/api/requests"
token    = "secret:desk"                 # optional, sent as a bearer token
headers  = { X-Source = "indra" }        # optional; a key goes in as "secret:<name>"
key_path = "/result/number"              # where the answer has the ticket's number
url_path = "/result/url"                 # where the answer has its address
body     = '''
{ "summary": "{title}", "description": "{body}", "urgency": "{severity}" }
'''
```

Names in braces are filled in: `{title}`, `{body}`, `{severity}`, `{priority}`, `{fingerprint}`, `{labels}`,
`{project}`, `{team}`, `{finding}`, `{file}`, `{line}`, `{class}` and `{run}`. Without `body`, all of them are sent
as one JSON object. Keep `{fingerprint}` in it, so that your tool can tell a ticket it already has.

A custom connector only creates tickets. It does not import work to the board, and **Sync tickets** skips it.

`kind = "mcp"` creates them with a tool of an MCP server instead:
[Create tickets through an MCP server](mcp.md#create-tickets-through-an-mcp-server).

### What goes over the network

Requests go through the system `curl` with the token passed on its stdin, never on the command
line. indra lists open items, comments, creates the tickets you ask for, and changes state (on GitHub, by adding the label
of the new state and removing the labels of the other mapped states). It never deletes an item,
and closes one only through a state you map, such as `done = "closed"`.

## Be careful with imported text

An imported item's title and description become the agent's instructions, and anyone who can
edit the ticket writes them. Run tracker work with a profile whose permission mode and tool rules
match how much you trust that tracker: `plan` or `manual` to review what it would do, a narrow
`allowed_tools` list for unattended runs, and secrets scoped to that profile only.
