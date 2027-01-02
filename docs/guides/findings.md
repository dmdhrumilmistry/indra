# Track findings until they are fixed

> **In short:** one list of every problem the reviews found. You decide what is real, somebody fixes it, and
> you close it.
>
> **Try it:** in the console open **Findings** and click the first one.

A review writes what it found into its own run. The **Findings** page brings all runs together: a problem that
three reviews reported is one line, not three.

<p align="center"><img src="../../assets/screenshots/findings.png" alt="The Findings page: the stages, the list, and one finding with how to fix it" width="760"></p>

## The stages

```text
 New --> Confirmed --> In progress --> To verify --> Closed
  \                                                    |
   `--- a false alarm closes at once                   `--> open again when it comes back
```

| Stage | It means | The next button |
|---|---|---|
| **New** | Nobody looked at it yet | **Confirm**, or **False alarm** |
| **Confirmed** | It is real and has to be fixed | **Start the fix**, or **Create ticket** |
| **In progress** | Somebody is fixing it | **The fix is in** |
| **To verify** | The fix is in. Check that it works | **Retest with an agent**, then **It is fixed: close** |
| **Closed** | It is done | **Open it again** |

Click a stage on top of the page to see only those. Click a stage on a finding to move it there.

When you close a finding you say how it ended: **Fixed**, **False alarm**, **Risk accepted** or **Duplicate**.
All but Fixed need a reason. The reason for a false alarm also goes to the next review of that code, so it is
not reported again. An accepted risk can have an end date: after it, the finding opens again.

indra moves a finding by itself in three cases only:

- A closed (fixed) finding that a newer review reports again is **open again**.
- A retest that still finds the problem opens it again. A retest that says *fixed* is shown on the finding,
  but **you** close it.
- **Sync tickets** moves a finding to **To verify** when its ticket is done.

A finding marked **not in the newest review** may be fixed. Run a retest to know.

## Give it to somebody

Open a finding and press **Change** beside **Owner** or **Due**. An owner is a person or a team, in your own
words. To change many, tick them in the list: **Create tickets**, **Assign** and **Move to...** appear.

**Activity** at the bottom of a finding shows who did what and when. Write a note there for the others.

**Download** saves the list you see as a spreadsheet file (CSV).

## Create tickets

Send a finding to the team that fixes it: Jira, GitHub Issues, ClickUp, Linear, any MCP server, or any other
tool with a web address.

1. Connect the tracker once, in **Settings > Connectors**: [how to](board.md#connect-a-tracker). Fill in
   **Team**, and the finding gets that team as its owner. Each team can have its own connector.
2. Press **Create** in the list, or **Create ticket** on a finding. That is all: one click, and the ticket is
   there.

Where does it go? To your only tracker. With several, to the one of the team that owns the finding, else to the
one you used last. Hold the mouse over the button to see it. The first time, indra asks.

**Want to look first?** Press **...** beside **Create ticket**. Choose the tracker, change the title, add a note,
and read **What the team will see**.

<p align="center"><img src="../../assets/screenshots/ticket.png" alt="The Create ticket window: where to send it, a note, and what the team will see" width="760"></p>

Good to know:

- **The evidence stays on your computer.** The ticket has the problem, the place, what can go wrong and how to
  fix it. It never has the payload or the steps to exploit it.
- **No double tickets.** When the tracker has a ticket for the finding already, indra links that one. An MCP
  server or a custom tool cannot be searched: there, indra knows only the tickets it created itself.
- There is a ticket already? Press **Link one** and type its number or paste its address.
- When you move the finding, indra writes a comment on its ticket. It never closes the ticket.
- To create many, tick the findings and press **Create tickets**. At most 25 at a time. A finding no agent double-checked has to be confirmed first.
- An agent can do it for you: `indra mcp` has [tools for findings and tickets](mcp.md#use-indra-from-your-own-agent).

## Your own tool

Does it have an MCP server? Choose **MCP** as the tracker:
[Create tickets through an MCP server](mcp.md#create-tickets-through-an-mcp-server).

Else choose **Custom**. indra posts each ticket as JSON to the **Site URL**. See
[Any other tool](board.md#any-other-tool) for the fields.

## Where it is kept

Everything is in indra's [database](database.md), on this computer: the findings, their stages, owners, due dates,
tickets and notes. The reviews also leave their files in your project (`.security-harness/`). When you delete those,
the findings stay in the list.

Viewers can read the page. Operators and admins can change findings. See [Users and roles](users-and-roles.md).
