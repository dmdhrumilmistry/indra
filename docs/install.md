# Install

Every way to install indra: the plugin for each agent, and the `indra` binary. To remove it, see [Uninstall](uninstall.md).

## Quick start

**1. Get indra** (one file; no Rust, Python or Node needed):

```bash
# Linux or macOS
curl -fsSL https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.ps1 | iex
```

**2. Open the console:**

```bash
indra serve --open
```

That's it. The console opens in your browser: launch agents, watch them, read their results.

| I want to... | Run |
|---|---|
| Use the console (the "server") | `indra serve --open` |
| Run agents on another machine too | in the console: **Machines > Add a machine**, then paste the one command it shows on that machine (it installs indra and joins; see [adding machines](guides/machines.md)) |
| Roll out to a team with Jamf, Intune or another MDM | **Machines > Add many machines** gives a key and the scripts; organization-wide settings go in `defaults.toml` / `managed.toml` (see [rolling out with MDM](guides/mdm.md)) |
| Run Claude Code on a local model (Ollama) | `indra claude -m qwen3-coder --pull` |
| Give a team accounts and roles | `indra user add alice` (see [users and roles](guides/users-and-roles.md)) |
| Build a workflow from a description | **Workflows > Create with Claude** in the console |
| Let my own Claude Code design workflows | `claude mcp add indra -- indra mcp` |
| Install with Rust instead | `cargo install --locked indra` |
| Get the newest version | `indra update` (or `indra update --auto on` to stay up to date by itself) |
| Tab completion in my shell | set up by the installer; else `indra completions --install` |
| Uninstall | see [Uninstall](uninstall.md) |

It is one program for every role: the same file is the console on your laptop and the agent
runner on a build box, so there is only ever one thing to install and keep up to date.

## Install

The harness ships for several agents. Full packaging details and the release
checklist are in [`docs/DISTRIBUTION.md`](DISTRIBUTION.md).

**Claude Code** - add this repo as a plugin marketplace and install the plugin:

```
/plugin marketplace add dmdhrumilmistry/indra
/plugin install indra@indra
```

`/plugin marketplace add` accepts any of: a GitHub `owner/repo` (as above), a full git URL
(`https://github.com/dmdhrumilmistry/indra.git`), or a local path to a clone
(e.g. `/plugin marketplace add ./indra` from the directory containing your checkout).
Then run `/plugin install indra@indra` and reload when prompted.

**Gemini CLI** - a native extension, manifest at the repo root:

```bash
gemini extensions install https://github.com/dmdhrumilmistry/indra
```

**opencode, Codex, or any [agentskills.io](https://agentskills.io) agent** - copy the
skills into a discovery directory. Codex additionally picks up `AGENTS.md` on its own:

```bash
git clone https://github.com/dmdhrumilmistry/indra
cd indra
indra skills install --to agents       # ~/.agents/skills
indra skills install --to opencode     # ~/.config/opencode/skills
# without indra: mkdir -p ~/.agents/skills && cp -R skills/* ~/.agents/skills/
```

**Graft is installed and set up automatically by the pipeline.** Stage 0 runs `npm install -g
@nanonets/graft` if it's missing (requires Node/npm), then `graft init <target> --no-agents --no-global`
to register the Graft MCP server and freshness hooks for the target repo. The graph itself (`<target>/graft/`,
auto-gitignored) is built during recon. To pre-install manually: `npm install -g @nanonets/graft`. Graft's
structural build is free and needs no API key; the optional `--deep` LLM pass uses `GRAFT_API_KEY` /
`GRAFT_PROVIDER` / `GRAFT_MODEL` when set.

**The other tools are also auto-installed by Stage 0 when missing** (via whatever package manager is on the
machine - winget/choco/scoop, brew, apt, npm/pip/go - see `references/tooling-setup.md`). Installs are
announced, prefer no-elevation methods, and never block the run: anything that can't be installed is simply
marked unavailable and the pipeline falls back. Stage 0 installs only what fills a missing capability group:

- SBOM: [`syft`](https://github.com/anchore/syft) · CVEs: one of [`grype`](https://github.com/anchore/grype)
  (preferred), [`trivy`](https://github.com/aquasecurity/trivy), or [`osv-scanner`](https://github.com/google/osv-scanner)
- Reports: `wkhtmltopdf` or `pandoc` (for PDF/DOCX); otherwise you get `report.html` (or a headless-Chrome PDF).

All of them are optional - the pipeline degrades gracefully to native search + manifest parsing if none install.
