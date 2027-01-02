# Check your code

How to look for security problems, fix them, and keep the cost down. Type the lines that start with `/` in
Claude Code (or your agent), inside your project's folder.

## Check everything

```
/sh-security-review .
```

The dot means "this folder". You can also ask in plain words:

```
/indra full security review of ./api
```

Prefer clicking? In the console, open **Run an agent**, choose **Full security review** and press **Run**.

## Check only some things

| I want to... | Type |
|---|---|
| Look for some kinds of problem | `/sh-security-review . classes:sqli,access-control` |
| Check only what changed since `main` | `/sh-security-review . since:main` |
| Only make a map of the code | `/sh-security-review . stage:recon` |
| Look harder | `/sh-security-review . depth:deep` |
| Make the report again | `/sh-security-review . stage:report` |
| Check one pull request, without posting | `/sh-pr-review <link to the PR> --dry-run` |

The names you can use after `classes:` are in [How it works](how-it-works.md#whats-inside).
Pull requests have [their own page](pr-review.md).

## Read the result

Everything is saved in your project, in `.security-harness/`, one folder per run. Open the `reports/` folder
inside it:

| File | What it is for |
|---|---|
| `README.md` | People. Start with this one |
| `report.html`, `report.pdf` | The same report, to open in a browser or send to someone |
| `results.sarif` | Tools such as GitHub code scanning |
| `findings.json` | Your own scripts |

Each problem in the report says where it is, how someone could use it, how sure indra is, how bad it is, and
how to fix it. In the console, open **Findings** to see the same thing, and to
[follow each problem until it is fixed](guides/findings.md).

## Fix what was found

```
/sh-fix                         # fix the verified problems
/sh-fix finding:SH-SQLI-001     # fix one of them
```

`sh-fix` works on a new branch. It writes a test for each fix. It does not commit or push, so **you** look
at the change first.

Then check that the problem is gone:

```
/sh-retest finding:SH-SQLI-001
```

The answer is **reproducible** (still there), **fixed**, or **cannot confirm**.

## Let Autopilot do all of it

```
/sh-autopilot secure this repo dry-run     # show the steps, do nothing
/sh-autopilot secure this repo             # do them
```

Autopilot checks the code, asks before it fixes anything, and checks the fixes. It never pushes. See the
[Autopilot guide](guides/autopilot.md).

## Think about threats first

A threat model lists what could go wrong, before you hunt for bugs. You can make one from code, or from a
design you have not built yet:

```
/sh-threat-model .
/sh-threat-model . design:docs/payments.md
```

It writes `threat-model.md`, with a picture of how data moves through your system. A full review makes one
too.

## Spend less

| Do this | Why it helps |
|---|---|
| `since:main` | Checks only what changed |
| `classes:sqli,secrets` | Looks for fewer kinds of problem |
| `models:cheap` | Uses smaller models. It may be wrong more often |
| Run it again on the same code | It reuses the map it already made |

## Choose the models

You do not have to: each step already uses a model that fits it.

| Step | Model |
|---|---|
| Map the code, model threats | `sonnet` |
| Hunt for simple patterns: secrets, crypto, open redirect, CSRF, misconfiguration | `haiku` |
| Hunt by following data: SQLi, XSS, SSRF, injection, path traversal, XXE, file upload, auth, CI/CD | `sonnet` |
| Hunt for logic mistakes: access control, race conditions, deserialization, prompt injection, business logic | `opus` |
| Combine problems, double-check them | `opus` |
| Write the report | `haiku` |

To change it, add `models:`:

```
/sh-security-review . models:max                          # opus for everything: best and most expensive
/sh-security-review . models:cheap                        # smaller models
/sh-security-review . models:verify=opus,hunt=sonnet      # choose per step
/sh-security-review . models:hunt.pattern=sonnet          # choose for one kind of hunt
```

The steps are `setup`, `recon`, `threat`, `hunt`, `chain`, `verify` and `report`. The hunts are
`hunt.pattern`, `hunt.trace` and `hunt.logic`. The models are `opus`, `sonnet`, `haiku` and `inherit` (the
one your agent is using).

## More options

| Option | What it does |
|---|---|
| `reuse:off` | Makes a new map even if the code did not change |
| `threats:off` | Skips the threat model and hunts for everything |
| `memory:off` | Does not read or write memory |

To check the files of a finished run yourself:

```bash
indra review check .security-harness/<run-id>
```

What happens inside a review, step by step, is in [How it works](how-it-works.md).
