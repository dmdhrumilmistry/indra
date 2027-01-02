# Uninstall

How to remove indra: the plugin or extension from each agent, the `indra` binary, and the files it
wrote. There is no single uninstall command. Each part below is removed on its own.

## The plugin, extension or skills

| Agent | Remove with |
|---|---|
| Claude Code | `/plugin uninstall indra@indra`, then `/plugin marketplace remove indra` |
| Gemini CLI | `gemini extensions uninstall indra` |
| Codex, opencode and other agents | delete the skill folders that `indra skills install` copied (see below) |

`indra skills install` copies the skills into `~/.agents/skills` (`--to agents`),
`~/.config/opencode/skills` (`--to opencode`) or `~/.claude/skills` (`--to claude`), or the same
folders inside a workspace with `--scope workspace`. It has no matching uninstall. Delete the `indra`
folder and every `sh-*` folder there by hand:

```bash
rm -rf ~/.agents/skills/indra ~/.agents/skills/sh-*
```

If you added indra's MCP servers to Claude Code yourself, remove them too:

```bash
claude mcp remove indra
claude mcp remove indra-siem
```

## The indra binary

Do these while the binary is still there, then delete it.

1. **Leave the hub**, on a machine that joined one. This stops the link and removes what keeps it
   running: the systemd user service `indra-node.service`, the launchd agent
   `~/Library/LaunchAgents/dev.indra.node.plist`, or the `indra-node` value under
   `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. Remove the machine in the hub's console too.

   ```bash
   indra node leave
   ```

2. **Remove Tab completion** that the installer set up (PowerShell: `indra completions powershell --uninstall`):

   ```bash
   indra completions --uninstall
   ```

3. **Stop the console** if `indra serve` is running (Ctrl+C in its terminal).

4. **Delete the binary.**

   | Installed with | Delete |
   |---|---|
   | `install.sh` | `~/.local/bin/indra` (or `$INDRA_INSTALL_DIR/indra`) |
   | `install.ps1` | the folder `%LOCALAPPDATA%\Programs\indra` (or `$env:INDRA_INSTALL_DIR`) |
   | `cargo install` | `cargo uninstall indra` |

5. **Remove the PATH entry** the installer added, by hand. On Linux and macOS it is a line under a
   `# indra` comment in `~/.profile`, `~/.bashrc` or `~/.zshrc`. On Windows it is the install folder in
   your user PATH.

Automatic updates (`indra update --auto on`) are a setting kept in indra's data folder. Nothing is
scheduled with the system, so it stops when the binary is gone.

## What indra wrote on this machine

Delete these folders to remove findings, settings, secrets, logs, the default memory vault and the review cache.

| What | Linux | macOS | Windows |
|---|---|---|---|
| Data ([the database](guides/database.md), memory vault, logs, secrets, metrics, update state) | `~/.local/share/indra` (or `$XDG_DATA_HOME/indra`) | `~/Library/Application Support/indra` | `%LOCALAPPDATA%\indra` |
| Settings (`indra.toml`) | `~/.config/indra` (or `$XDG_CONFIG_HOME/indra`) | `~/.config/indra` | `~/.config/indra` and `%APPDATA%\indra` |
| PR review cache | `~/.cache/indra` (or `$XDG_CACHE_HOME/indra`) | `~/Library/Caches/indra` | `%LOCALAPPDATA%\indra\cache` |

An `indra.toml` in a project folder, and the folders set with `SH_METRICS_DIR` or
`SH_REVIEW_CACHE_DIR`, are wherever you put them.

## What it wrote in your repositories

Reviews and the other skills write inside the codebase they work on. These are yours to keep or delete.

| Path in the target | Written by |
|---|---|
| `.security-harness/` | review runs, the threat model and the codebase's memory vault |
| `autopilot/` | `sh-autopilot` runs (state, ledger, reports) |
| `graft/`, and the `graft` entry in `.mcp.json` | the Graft code graph that recon builds |
| `detections/`, `triage/`, `incidents/`, `playbooks/`, `hunts/`, `purple/`, `hardening/`, `fixes/` | the blue-team and fix skills |
| `dependencies/`, `advisories/`, `phishing/`, `disclosures/`, `authz/`, `redteam/` | the dependency, CVE, phishing, disclosure, access-control and agent red-team skills |
| `.indra/` | workflows saved from the console, and a project memory vault if you made one |

A review also adds a `.security-harness/` line to the target's `.gitignore`.

Tools that a review installed for itself (Graft, syft, a CVE scanner, a PDF engine) are ordinary
packages. Remove them with the package manager that installed them, for example
`npm uninstall -g @nanonets/graft`.
