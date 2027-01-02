# Local models with Ollama

> **In short:** Run agents on a model on your own computer. No API cost, and your code stays with you.
>
> **Try it:** install [Ollama](https://ollama.com), then run `indra claude -m qwen3-coder --pull`.

indra runs agents on models you host with [Ollama](https://ollama.com), in three ways:

| What runs where | How |
|---|---|
| The whole agent on a local model | a profile with `provider = "ollama"` |
| The main agent on Anthropic, its subagents on a local model | a profile with `subagent_provider = "ollama"` |
| One role or one step on a local model | plan and delegate, or a workflow task, naming such a profile, or a task's own `model` and `provider` |

Claude Code works with all three (Ollama 0.14 and later serves the Anthropic Messages API it
speaks). Codex works with the first (`--oss`). Other runners can be pointed at Ollama with
their own options in a profile's `env`.

## Quick start: Claude Code on a local model

```bash
OLLAMA_CONTEXT_LENGTH=65536 ollama serve     # Claude Code needs a big context window
indra claude -m qwen3-coder --pull           # pull it if needed, check it, start Claude Code
```

`indra claude` is Claude Code itself, interactive, in your terminal, with every model call
going to Ollama. Before it starts, it checks that:

- the server answers and is Ollama 0.14 or later;
- the model is pulled (`--pull` pulls it, with progress);
- the model supports tool calling (Claude Code works through tools);
- its context window is big enough: at least 32k, ideally 64k.

What else it takes:

| Flag | |
|---|---|
| `-m MODEL` | the Ollama model to run |
| `--ollama URL` | another machine's server (default `http://localhost:11434`) |
| `--subagents MODEL` | keep Claude on Anthropic, run only its subagents on this local model |
| `--profile NAME` | start from a profile in `indra.toml` (model, provider, mode, tools, env and secrets) |
| `--context TOKENS` | the window to tell Claude Code (default: what the server runs the model with) |
| `--pull`, `--no-check`, `--dry-run` | pull first; skip the checks; print what would run |
| `-- ARGS` | Claude Code's own flags, e.g. `-- --resume` or `-- -p "fix the tests"` |

The same Claude Code, started with an Ollama profile, is also on the console's **Terminal** page
(`indra serve --shell`): pick the profile, then **Claude Code**. And an agent that ran on Ollama
reopens there on Ollama, not on Anthropic.

## The whole agent on Ollama

```toml
[[profile]]
name        = "local"
runner      = "claude"                # or "codex"
model       = "qwen3-coder"           # a model your Ollama server has (`ollama pull qwen3-coder`)
provider    = "ollama"
# ollama_url = "http://gpu-box:11434" # another machine's Ollama; default: this machine
```

For Claude Code, indra sets the base URL and maps `opus`, `sonnet` and `haiku` (and Claude
Code's own background model and subagent model) to `model`, so agent files that say
`model: opus`, like the indra plugin's, run on the local model too. Anything the profile's `env`
sets itself wins. For Codex, it adds `--oss -m <model>` and points Codex at the server.

## Subagents on Ollama, the main agent on Anthropic

```toml
[[profile]]
name              = "lead-local"
runner            = "claude"
model             = "opus"            # the main agent: plans, decides, reviews
subagent_model    = "qwen3-coder"     # every subagent it spawns
subagent_provider = "ollama"
```

Claude Code sends all of a session's model calls to one base URL, so indra points it at its
**model router**: a small proxy on `127.0.0.1` in the indra process that starts the agent (the
console, or `indra node` on another machine). The router reads each request's model: the
subagent model goes to Ollama, everything else goes to Anthropic (or to the `ANTHROPIC_BASE_URL`
the profile already set, such as a gateway). Responses stream through unchanged.

## When Anthropic fails: fallbacks

A profile can name where Claude Code's model calls go when its Anthropic endpoint fails (it cannot be
reached, or answers 429, 5xx or 529 overloaded), tried in order:

```toml
[[profile]]
name     = "resilient"
runner   = "claude"
model    = "opus"
fallback = [
  { url = "https://gateway.example.com", model = "claude-opus-4-1", api_key_env = "GW_KEY" },
  { url = "ollama", model = "qwen3-coder" },
]
env = { GW_KEY = "secret:gateway" }
```

A fallback can also name an `[[account]]` instead of a key: `{ account = "team-max" }` sends the
request to Anthropic's API with that account's credential, an API key or a Claude subscription OAuth
token (sent as a bearer token with Anthropic's OAuth beta flag), so a second subscription or a team
key can carry a session when the first is rate limited.

indra points the agent at its model router, which sends each request to Anthropic first and, only
when that fails, to each fallback in turn, with the request's model rewritten to the fallback's. The
agent's own login never goes to a fallback: each gets its own key (from `api_key_env`, which indra
removes from the agent's environment and keeps for the router) or none (Ollama), and a key is only
sent over https or to this machine. Settings > Profiles has the same, and `GET /api/ollama` shows how
many requests fell back.

## What reaches Ollama

Nothing that identifies you. The router drops `authorization` and `x-api-key` before a request
goes to Ollama, and a whole agent on Ollama goes through the router for this reason alone:
Claude Code sends whatever login it has (an API key, or a Claude subscription login) to its base
URL, and that should never reach a model server, least of all one on another machine over plain
HTTP. On the Anthropic leg the router passes the agent's own credentials through and adds none.

Each launch gets its own route behind a random path, so another program on the machine cannot
borrow it by guessing the port. The **Settings > Profiles** page, Launch and `GET /api/ollama`
show how many requests went each way.

## Picking a model

**Tools > Local models (Ollama)** lists the server's models with their size, tool calling and
context window, marks which ones can run Claude Code, and pulls new ones with progress. Model
fields everywhere suggest the server's models next to Claude's aliases.

On **Run an agent** (under **More options**), **Runs on** overrides the profile for one launch: the whole agent on Ollama, or
Anthropic with its subagents on Ollama (and the subagents' model). Before you launch, Launch
checks the model and warns if it is not pulled, cannot call tools, or has too small a window.

## The context window

Claude Code's system prompt and tool definitions alone take about 20k tokens. Two settings
matter:

- **Ollama's window** for the model: the server's default is small. Start it with
  `OLLAMA_CONTEXT_LENGTH=65536` (or set the context length in the Ollama app). The checks warn
  when a loaded model runs with less than 32k.
- **What Claude Code thinks the window is.** It does not know local models, assumes a very large
  window and would never compact the conversation. indra sets `CLAUDE_CODE_MAX_CONTEXT_TOKENS`
  for it: the window the server runs the model with when it can see it, else 65536. Set it in a
  profile's `env` (or `indra claude --context`) to match your server.

## In workflows and teams

A workflow task can name a profile and override its model and provider:

```toml
[[workflow.task]]
id       = "triage"
profile  = "local"
model    = "llama3.3"                 # this step only
provider = "ollama"
prompt   = "Sort the findings in {target}/.security-harness by file"
```

In plan and delegate, each role is a profile, so a planner on Opus and a `local` worker give
"Claude plans, a local model builds" across processes, and a `lead-local` worker gives it inside
each step as well.

## Notes

- A small local model may not follow the security skills' longer instructions as well as Opus
  or Sonnet. Hand it narrow, well-specified steps (the worker role) and keep the planner and
  reviewer on a strong model.
- Nodes need an indra built from the same version as the hub to understand these fields.
- `GET /api/ollama` (models and pulls), `GET /api/ollama/check?model=` and
  `POST /api/ollama/pull {model}` are the console's API for this.

## A default Ollama server

If Ollama runs on another machine (a GPU box), type its address under **Settings > Tools > Local
models (Ollama)** and click **Save as default**. Agents set to run on Ollama then use that server
whenever their profile names none, and the model list shows its models. Leave the address empty
and save to go back to `http://localhost:11434`. The default is kept in indra's data folder, so it
can be saved even when the console's settings are locked.
