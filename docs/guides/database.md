# Where indra keeps its data

> **In short:** everything the console knows is in one file on your computer: `indra.db`. It is still there after a
> restart. There is no database to install.
>
> **Try it:** run `indra db info`.

## The commands

| Command | What it does |
|---|---|
| `indra db info` | Shows where the file is, and what is in it |
| `indra db backup FILE` | Saves a copy. The console can keep running |
| `indra db export` | Prints everything as JSON, for your own scripts |

The file is in [indra's data folder](../uninstall.md#what-indra-wrote-on-this-machine).

**Put a backup back:** stop the console. Delete `indra.db`, `indra.db-wal` and `indra.db-shm` in the data folder.
Copy your backup there as `indra.db`.

Do not copy `indra.db` by hand while the console runs: the newest changes may still be in the file beside it. Use
`indra db backup`.

## What is in it

| What | Since when it is there |
|---|---|
| What the reviews found | As soon as the **Findings** page (or `indra mcp`) sees the run |
| Stages, owners, due dates, tickets and notes of findings | When you change them |
| Boards, learnings, lessons, installed plugins, what accounts used, what triggers did | When they change |
| Workflow runs, and plans you gave to a team | While they run, step by step |
| Agent sessions | When they start, and when they end |
| The last dependency check of each project | When it ends |

Good to know:

- **Findings outlive their run.** When somebody deletes the folder of a review run, its findings stay in the list.
  The finding says so: an agent cannot fix or retest it from that run any more. Close it when you do not need it.
- **indra was stopped in the middle of something?** The run says "indra stopped while it ran". It does not start
  again by itself, because its steps may have changed things already. Start it again yourself.
- The console and `indra mcp` can use the file at the same time.

## Findings are a graph

Each finding is linked to what it has to do with. That is how the page can show **Related findings**: the same file,
the same ticket, or the same kind of problem.

```
finding --found_in--> run --of--> project
finding --in--------> file
finding --is_a------> class      (for example sqli)
finding --owned_by--> team
finding --tracked_by-> ticket
```

Your own tools can read it: it is a normal SQLite file. Open a backup, or open it read-only. Two tables hold the
graph, `node` (`id`, `kind`, `label`, `props`) and `edge` (`src`, `rel`, `dst`, `props`). For example, the files with
the most findings:

```sql
SELECT file.label, count(*) AS findings
FROM edge JOIN node AS file ON file.id = edge.dst
WHERE edge.rel = 'in' GROUP BY file.id ORDER BY findings DESC;
```

The tables can change in a new version of indra.

## What is not in it

| What | Where it is | Why |
|---|---|---|
| Secrets | `secrets/`, encrypted | So a copy of the database has no keys in it |
| Users, and keys of other machines | `users.json`, `enroll-keys.json` | So a copy signs nobody in |
| The audit logs, and the full output of agents | `logs/`, `engagements/` | Files that only ever grow |
| The memory notes | `memory/`, Markdown | So you can open them in Obsidian |
| Settings | `indra.toml` | So you can edit them |
| The evidence of a review | `.security-harness/` in your project | The database has a copy of each finding |

To keep everything, save the whole data folder while the console is stopped.

Findings and sessions are private. Only your user can read the file. Keep a backup as private as that.

## You used indra before it had a database

The first start reads the old files (`findings.json`, `board.json`, `learnings.json` and the others) into the
database. The old files stay as they were, and indra does not use them any more. Delete them when you are happy.

## When it does not work

| You see | Do this |
|---|---|
| `cannot open .../indra.db` | Is the disk full, or the folder not yours? The console does not start without its database |
| `a newer indra made it` | Run `indra update` |
| `database is locked` | Another program keeps it busy, for example a database viewer. Close that |
| `... cannot be read, so it is not in the new database` | An old file is damaged. indra leaves it as it is, so you can look at it |
