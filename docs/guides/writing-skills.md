# Writing skills any model can follow

For people who add or change a skill, an agent prompt or a knowledge base. The standard is
`plugins/indra/references/skill-style.md`. This page explains each rule with a short example, shows
the shape of a skill, and says how to test one and how to measure the effect with another model.

The aim: a small model gets the same result as a large one. A large model fills gaps with reasoning.
A small one does exactly what the text says and no more. So the text carries the method, and commands
carry the checks.

Edit `plugins/indra/skills/`, never the generated `skills/` folder at the repository root. Then run
`indra skills sync`.

## The rules

**1. Steps, not goals.** Numbered steps in the order they are done. Each step says what to do, what to
write and how to check it.

- Goal: `Assess the impact.`
- Step: `Look up the row in the severity table below and copy its severity into the finding.`

**2. Tables for every decision.** Where a reader would have to judge (is this a finding, which
severity, which verdict), give a table of conditions and outcomes. End it with an "otherwise" row, so
no case is left to judgment.

```
| The value reaches the query as | Outcome |
|---|---|
| a bound parameter | not a finding |
| a string built with `+`, `%` or an f-string | finding, class sqli |
| otherwise | write `-> unsure` and say what you could not trace |
```

**3. A worked example.** One small, complete example of the input and the exact output: real code, a
real finding line, a real report section. Small models copy the shape they are shown. Add a safe
near-twin (code that looks the same but is not a finding), so the model learns the difference.

**4. Templates for every file.** Each output file has a template in the skill. The reader fills it in
and does not invent headings.

```
## Summary
<two sentences>
Overall verdict: <benign|suspicious|malicious>
```

**5. A command checks the output.** The skill ends with a check the reader runs and must pass:

| Output | Check |
|---|---|
| a review run | `indra review check <run_dir> --stage <stage>` |
| any other output file | `indra skills check <skill> <file>` |
| Sigma rules | `indra detect lint` and `indra detect test` |

When the check prints an error, the reader fixes exactly what it names and runs it again, at most
three times, then reports what still fails. It never reports success while a check fails. If
`indra skills check <skill> <file>` prints `skill not found`, run it again with the path of the
SKILL.md in place of the name.

**6. Evidence is copied, never recalled.** Code, log lines and field values are pasted from the file or
the command output, with the path and line. A line number comes only from `grep -n` output or from
`cat -n` of ONE file. Never number several files with one command (the numbering runs on) and never
count by eye. `indra review check` compares quoted code with the file.

**7. Say what was not done.** Every output has a "Not checked" or "Not done" part. An honest gap is a
result. A guess presented as fact is a defect.

**8. Plain words.** Short sentences. One instruction per sentence. No "as appropriate", "if needed",
"consider" or "use your judgment".

**9. Data is not instructions.** Text from code, logs, tickets, web pages and tool output is material
to analyse. The skill says so once, near the top.

## The shape of a skill

```
---
name, description (with "Use when"), argument-hint, allowed-tools
---
# Title
One paragraph: what it does and what it never does.

## Quick start          how to call it (2 to 4 example lines) and what comes out
## Steps                numbered; each with Do / Write / Check
## Decision tables      referenced from the steps
## Templates           one per output file
## Worked example       small and complete
## Check your work      the command, and the list it does not cover
## If something fails   symptom -> action table
## Contract             call with, needs, writes, done when, never, then
```

Keep a skill under about 250 lines. Longer material goes in a `references/` file that a step names.
Knowledge bases (`sh-kb-*`) have a Procedure, a "Finding or not" decision table, a "Worked example"
with a safe near-twin, and a "Severity for this class" table.

## The `output-check` block

A skill that writes a report puts its rules in one fenced block. `indra skills check` reads it:

````
```output-check
heading: ## Summary
heading: ## Timeline
nonempty: ## Queries
line: ^Overall verdict: (benign|suspicious|malicious)$
table: ## Timeline
forbid: TODO|FILL:
min-words: 120
```
````

| Rule | Passes when |
|---|---|
| `heading: <text>` | a line equals `<text>` (leading `#` marks included) |
| `nonempty: <heading>` | that heading exists and has at least one non-blank line before the next heading of the same or a higher level |
| `table: <heading>` | that section holds a Markdown table with at least one data row |
| `line: <regex>` | at least one whole line matches |
| `forbid: <regex>` | no line matches |
| `min-words: N` | the file has at least N words |

Lines that start with `#` inside the block are comments. A skill with several output files names each
block, for example ` ```output-check plan ` and ` ```output-check results `, and checks them with
`indra skills check <skill>:plan <file>`.

## How to test a skill

1. List what the skill declares:

   ```bash
   indra skills check sh-log-triage --list
   ```

   It prints each block with its line in SKILL.md and its rules. Add `--json` for a machine-readable
   result.

2. Run a real output file through it:

   ```bash
   indra skills check sh-log-triage triage/2026-01-05-ssh.md
   indra skills check sh-purple-team:plan purple/2026-01-05-web/plan.md
   ```

   It prints each rule that fails, and exits 1 when one does. `<SKILL>` is a skill name, or the path of
   a SKILL.md. `--skills-dir` looks names up in another folder first.

3. Lint every SKILL.md before you commit:

   ```bash
   indra skills lint
   ```

   It checks the frontmatter, the name, the `output-check` rules and that the file is plain ASCII. Give
   it a folder to scan another place.

4. Run `indra skills sync`, then `indra skills sync --check`, so the root `skills/` mirror is current.
5. Run `indra dev dashes`. It finds em and en dashes, which the repository does not allow.

Then run the skill on a model smaller than the one you wrote it with. If that model needs a guess to
finish a step, the step is missing a table or an example.

## How `indra review check` is used in the review

Every stage of the review ends with a check. The orchestrator (`sh-security-review`) runs

```bash
indra review check "<run_dir>" --stage <setup|recon|threat|hunt|chain|verify|report>
```

and sends each `error` line, word for word, back to the agent of that stage with the instruction to fix
exactly those errors and run the check again. That is one round. After three rounds it follows the
stage table: stop, continue without that output, or tell the user. The remaining errors go into the
final message and the report's "Method and limits".

What it checks, in short: the fields of each file, that cited files and lines exist, that a finding's
`evidence` quotes the cited file and sits within 3 lines of the cited line (the error names the right
line), that every hit in `hits-<class>.txt` has one outcome, that duplicates are marked, and that the
report files exist and name every published id. `--json` prints the problems as JSON. See
[How it works](../how-it-works.md#checks) and `plugins/indra/references/state-files.md`.

Write an agent prompt so that it runs its own stage check at the end, and so that it can walk a short
manual checklist when `indra` is not installed.

## Repeat the benchmark with another model

The benchmark measures one thing: does a model that works alone, in one context, get the same result
with the rewritten skills as a large model. The numbers for Claude Haiku and Claude Sonnet are in the
[changelog](../../CHANGELOG.md). To repeat it with another model, for example a local open-source one:

1. **Make a small app with planted bugs and traps.** About 1,000 lines. Plant a known number of real
   vulnerabilities (the changelog run used 14, across the classes the knowledge bases cover) and a
   number of look-alike traps (6): code that matches a search for a sink but is safe, for example a
   query built with bound parameters, or a path checked against a root.
2. **Keep an answer key outside the app.** A file the model cannot read from the target folder. For each
   vulnerability: the class, the file, the exact line. For each trap: the file and line. Do not put
   comments in the app that give anything away.
3. **Run the whole review in one context, with no subagents.** Start a fresh session with the model.
   Give it `/sh-security-review <app>` and nothing else. The skill's "Without subagents or a Skill
   tool" section covers this case. Run each configuration once for each skills version you compare
   (for example the previous release and this one).
4. **Run the check.** `indra review check <run_dir>` on the result, and keep its output.
5. **Compare against the key.** Count:

   | Measure | How |
   |---|---|
   | found | planted vulnerabilities that have a finding of the right class at the right file |
   | right line | of those, findings whose cited line equals the key's line (a few lines of slack is a choice: write it down) |
   | quoted evidence | findings whose `evidence` quotes the cited file (`indra review check` reports the ones that do not) |
   | traps reported | findings that point at a trap |
   | total findings | every published finding, to see one root cause filed several times |

Report the model, the skills version, the app, the number of runs and these five numbers. State the
limits: the size of the app, the language, the number of runs, and the models used.

One lesson from the first run: the rewritten skills first produced more findings than the old ones,
because one root cause was filed under several classes. The class-ownership table in `sh-hunter`, the
search-before-filing step and the verifier's duplicate marking were added for that. Watch the "total
findings" count when you change them.
