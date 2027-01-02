# When something goes wrong

Find what you see, then try the fix.

## Installing

| What you see | Try this |
|---|---|
| `indra: command not found`, or "not recognized" | Close the terminal and open a new one. Still missing? Run the [installer](install.md#the-indra-program) again |
| `unrecognized subcommand` | Your indra is older than these docs. Run `indra update`. If the command is still missing, it is not in a release yet: [install the newest code](install.md#newest-code) |
| `/indra` does not show up in Claude Code | Close Claude Code and open it again. Still missing? Run the two `/plugin` lines from [Start here](start.md#step-2-give-claude-the-security-skills) again |

## Opening the console

| What you see | Try this |
|---|---|
| The browser did not open | Copy the web address that `indra serve` printed and paste it into your browser |
| "Access token needed" | Use the **whole** address that `indra serve` printed. The key is part of it |
| The page stopped working | Is the terminal with `indra serve` still open? Start it again |
| The port is in use | Another program, or another console, has it. Try `indra serve --open --bind 127.0.0.1:7900` |

## Running an agent

| What you see | Try this |
|---|---|
| The **Run** button is grey | Type what the agent should do, and pick an agent and a folder. The yellow note says what is missing |
| "No agent is installed" | Install Claude Code, Codex or Gemini CLI on that computer, then reload the page |
| Your project is not in the **Folder** list | Stop indra, go to your project's folder and start it there, or run `indra serve --target path/to/project --open` |
| The agent does nothing | It may be waiting for you. Open **Agents** and answer it |
| It says `/sh-...` is unknown | The security skills are not installed where the agent runs. Do [step 2](start.md#step-2-give-claude-the-security-skills) on that computer |
| It costs too much | Set a **Spending limit** under **More options** (API billing only), or check [fewer things at once](usage.md#spend-less) |

## Log data

| What you see | Try this |
|---|---|
| SOC pages are empty, or "This flow needs one" | Add a data source in **Settings > MCP & tools**, then press **Test**. See [MCP & tools](guides/blue-team.md#mcp--tools) |
| You may not open the SOC page | You need the operator role. See [Users and roles](guides/users-and-roles.md) |

## Still stuck?

- Run `indra check`. It looks for mistakes in your settings.
- More about agents that fail or stop: [Agents at work](guides/processes.md#troubleshooting).
- More about other computers: [Add a machine](guides/machines.md#troubleshooting).
- Ask on [GitHub](https://github.com/dmdhrumilmistry/indra/issues). Remove passwords and private code first.
