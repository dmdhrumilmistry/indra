# Install

indra has two parts. Most people want both.

| Part | What it gives you | Need it? |
|---|---|---|
| **The skills** | Teach your AI agent to do security work | Yes |
| **The indra program** | The console in your browser, memory, and commands for the terminal | Yes for the console. Code reviews also work without it |

First time? [Start here](start.md) walks you through it with pictures.

## The skills

Find your agent and do what the row says.

| Your agent | Do this |
|---|---|
| **Claude Code** | Type `/plugin marketplace add dmdhrumilmistry/indra`, then `/plugin install indra@indra` |
| **Gemini CLI** | Run `gemini extensions install https://github.com/dmdhrumilmistry/indra` in a terminal |
| **Codex, opencode and others** | See below |

For Codex, opencode and other agents, [install the program](#the-indra-program) first. Then:

```bash
git clone https://github.com/dmdhrumilmistry/indra
cd indra
indra skills install --to agents       # Codex and most others
indra skills install --to opencode     # opencode
```

No indra program? Copy the folders yourself:

```bash
mkdir -p ~/.agents/skills && cp -R skills/* ~/.agents/skills/
```

## The indra program

It is one file. You do not need Rust, Python or Node.

Mac or Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/dmdhrumilmistry/indra/main/install.ps1 | iex
```

Open a **new** terminal and check that it works:

```bash
indra --version
indra serve --open
```

### With Docker, Kubernetes or Helm

For a server that is always on. See [Docker and Kubernetes](guides/docker-and-kubernetes.md).

```bash
docker run --rm -p 127.0.0.1:7878:7878 -v indra:/data ghcr.io/dmdhrumilmistry/indra
```

Open the address it prints, with `127.0.0.1` as the host.

### With Rust

If you have [Rust](https://rustup.rs) 1.89 or newer:

```bash
cargo install --locked indra
```

### Newest code

These docs describe the newest code. A feature can be here before it is in a release. To get it now, with
Rust:

```bash
cargo install --locked --git https://github.com/dmdhrumilmistry/indra indra
```

The [changelog](../CHANGELOG.md) says which version added what.

## Update

| Part | How |
|---|---|
| The indra program | `indra update`. To let it update itself: `indra update --auto on` |
| The container | Start the new version of the image ([how](guides/docker-and-kubernetes.md#update)) |
| Claude Code plugin | `/plugin marketplace update indra` |
| Gemini CLI extension | `gemini extensions update indra` |
| Copied skills | `git pull` in the clone, then `indra skills install` again |

## Extra tools

A review can use a few more programs: Graft (a map of the code), `syft` (a list of packages), a scanner for
known vulnerabilities, and a PDF maker.

**You do not have to do anything.** The review tells you what is missing and tries to install it. If that
does not work, it carries on without it. The full list is in
[tooling-setup.md](../plugins/indra/references/tooling-setup.md).

## Remove it

See [Uninstall](uninstall.md).
