# Commands

The `indra` commands you will use most, by job. Add `--help` to any of them to see every option, for example
`indra serve --help`.

These go in a **terminal**. Lines that start with `/` go in your **agent** instead; those are in
[What can indra do?](features.md)

## Every day

```bash
indra serve --open              # open the console in your browser
indra agents                    # which agents are running, and which wait for you
indra attach                    # follow an agent and talk to it from the terminal
indra update                    # get the newest version
```

To open the console for another folder, or for several:

```bash
indra serve --target ~/code/api --target ~/code/web --open
```

## Check packages and scanner results

No AI model is used for these.

```bash
indra deps list ./api                         # the packages this folder uses
indra deps audit ./api                        # which of them have known holes
indra deps audit ./api --fail-on high         # the same, and fail in CI if one is high or worse
indra review import out.sarif --target ./api  # bring in scanner results
indra review cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'   # work out a score
```

`indra deps audit` sends package names and versions to `api.osv.dev`, and nothing else.

## Look at logs and e-mails

First connect a log source in **Settings > MCP & tools**. All of these only read.

```bash
indra siem list                    # the log sources you connected
indra siem summary wazuh           # what happened, in short
indra siem search wazuh "web-01"   # look for something
indra ioc extract report.txt       # pull addresses, hashes and links out of a text
indra ioc email reported.eml       # look inside a saved e-mail, without opening its links
```

## Work on detection rules

```bash
indra detect lint detections/      # is every rule written correctly?
indra detect test detections/      # does every rule catch what it should?
```

More in [Detection as code](guides/blue-team.md#detection-as-code-indra-detect).

## Run workflows

```bash
indra run                                 # list your workflows
indra run nightly                         # run one
indra workflow templates                  # the 22 ready-made ones
indra workflow add daily-dependency-audit # add one (it stays off until you turn it on)
```

More in [Workflows and automations](guides/workflows-and-automations.md).

## Use memory

```bash
indra mem recall "raw sql in django"   # what do we know about this?
indra mem search "csrf"                # find notes
indra mem tree                         # draw the notes as a tree
```

More in [Memory](../tools/indra/README.md#memory-indra-mem).

## Use a local model

```bash
indra claude -m qwen3-coder --pull     # Claude Code on a model on your own computer
```

You need [Ollama](https://ollama.com) first. More in [Local models](guides/local-models.md).

## Other computers

```bash
indra join <address> <code>    # add this computer to a console (the console shows the command)
indra nodes                    # are my machines all right?
indra node leave               # take this computer out again
```

More in [Add a machine](guides/machines.md).

## Set things up

```bash
indra init                     # write a settings file (indra.toml) with examples
indra check                    # look for mistakes in it
indra user add alice           # give someone a login
indra secret set jira          # store a password or key safely
indra completions --install    # finish commands with the Tab key
```

## Everything

The [full reference](../tools/indra/README.md) has every command, setting and file.
