# Severity, CVSS and confidence

Three separate values. **Severity**: how bad it is if real. **CVSS**: the same thing as a standard
vector and score, computed by the verifier. **Confidence**: how sure we are that it is real and
reachable. Never raise one to match another. A confirmed minor issue is `severity: low,
confidence: 95`. An unproven serious one is `severity: critical, confidence: 40,
status: needs-runtime`.

## 1. Hunter: first severity (before verification)

Find the row for what the attacker gains, then the column for who can reach it. Use the first row
that fits. This table gives the hunter's FIRST severity. The verifier's FINAL severity is the CVSS
band of section 3, and the two may differ (a signed-in SQL read is `high` here and `medium` at 6.5):
that is expected, and the final one is what the report shows. Every knowledge base's "Severity for
this class" table follows this table; where one seems to disagree, this table wins.

**Open registration.** When anyone can create an account (a public sign-up route), the attacker
still needs an account: use the "Any signed-in user" column and `PR:L`. Write
`registration is open (<file:line>)` in the rationale so the reader knows the account is cheap.

**No attack, no finding.** The last-but-one row (hardening gap) is for the verifier only. A hunter
does not file a hardening gap: it writes a `- hardening:` line in its ledger block (sh-hunter.md
step 4).

| What the attacker gains | No login needed | Any signed-in user | Admin or internal only |
|---|---|---|---|
| Runs code or commands on the server; reads or writes the whole database; logs in as any user; takes cloud or signing credentials | critical | high | medium |
| Reads or changes other users' data, one record or one tenant at a time; reads arbitrary server files; becomes admin | high | high | medium |
| Runs script in another user's browser without the victim doing more than opening a page (stored XSS) | high | high | medium |
| Needs the victim to click a crafted link or visit a page (reflected XSS, CSRF, open redirect) | medium | medium | low |
| Weak protection of secrets with no direct exploit shown (fast password hash, predictable token, hardcoded key, disabled certificate check) | high | medium | medium |
| Makes the server send requests to hosts the attacker picks, internal ones included | high | medium | low |
| Leaks limited information (versions, stack traces, internal paths, one non-sensitive field) | low | low | info |
| Hardening gap with no attack shown (missing header, verbose error, permissive default) | low | low | info |
| otherwise | medium | medium | low |

## 2. Verifier: CVSS 3.1 without arithmetic

Pick each metric with its test, write the vector, then get the score from the command in 2.2.
Never work the score out by hand and never guess it.

### 2.1 The eight metrics

| Metric | Value | Choose it when |
|---|---|---|
| AV | `N` | the entry point is reached over the network (HTTP, queue, webhook). Default for web apps. |
| AV | `L` | the attacker needs a shell or a local file on the machine (CLI tool, local config). |
| AC | `L` | the attack works every time with one or a few requests. Default. |
| AC | `H` | it needs a race, a guess of a secret value, a man-in-the-middle position, or an unusual configuration. |
| PR | `N` | `reachability` is `unauthenticated`. |
| PR | `L` | any signed-in user can do it (also a self-registered account). |
| PR | `H` | only an admin or operator can do it. |
| UI | `N` | no other person has to do anything. |
| UI | `R` | a victim must click a link, open a page or upload a file. |
| S | `U` | the damage stays inside the application and its own data. Default. |
| S | `C` | the attack reaches something else: another user's browser (XSS), an internal service or cloud metadata (SSRF), the host under the app (escape from a sandbox or container). |
| C | `H` / `L` / `N` | H: reads everything of a kind (all rows, any file, credentials). L: reads a limited part. N: reads nothing. |
| I | `H` / `L` / `N` | H: changes anything of a kind (any row, any file, runs code). L: changes a limited part. N: changes nothing. |
| A | `H` / `L` / `N` | H: can stop the service or destroy data. L: can slow or partly disrupt it. N: no effect. Use N unless the PoC shows an effect. |

Write the vector as `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_`.

### 2.2 Scores for common vectors

Run the command with your vector. It prints the score and its band:

```bash
indra review cvss 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'     # prints: 8.8 high
```

Copy the score into `cvss.score`. `indra review check` computes the score again from the vector
and names the right number when the two differ.

Only when that command does not exist (`indra review cvss --help` fails): find your vector in the
table below (the part after `CVSS:3.1/`). If it is not there, take the row that differs in the
fewest metrics, never a row with a lower C, I or A value than yours, use its score, and write
"score taken from the nearest listed vector" in `verification.rationale`.

| Vector | Score | Typical case |
|---|---|---|
| AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H | 10.0 | pre-auth takeover that also reaches other systems |
| AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H | 9.9 | signed-in user to full control beyond the app |
| AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | 9.8 | pre-auth command injection, deserialization, SQL write |
| AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | 9.1 | pre-auth read and write of all data, auth bypass, forged tokens |
| AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | 8.8 | signed-in user runs code |
| AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H | 8.8 | CSRF or click-through leading to full account control |
| AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N | 8.6 | pre-auth SSRF reading cloud metadata or internal services |
| AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N | 8.1 | signed-in user reads and changes any user's data, becomes admin |
| AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H | 8.1 | pre-auth code execution that needs a race or a guess |
| AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | 7.8 | local user to full control |
| AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N | 7.7 | signed-in SSRF reading internal services |
| AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N | 7.5 | pre-auth read of all data or any file (SQL read, traversal) |
| AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N | 7.5 | pre-auth change of any data |
| AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | 7.5 | pre-auth denial of service |
| AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N | 7.4 | predictable reset or session token, takeover after guessing |
| AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H | 7.2 | admin-only code execution |
| AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N | 7.1 | signed-in user reads all, changes some |
| AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N | 6.5 | IDOR: signed-in user reads any user's records |
| AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N | 6.5 | signed-in user changes any user's records |
| AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N | 6.5 | CSRF on one state-changing action |
| AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N | 6.5 | pre-auth limited read and write |
| AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N | 6.1 | reflected XSS; open redirect used to steal a token |
| AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N | 5.9 | weak crypto or disabled certificate check, read after interception or cracking |
| AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N | 5.4 | stored XSS planted by a signed-in user |
| AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N | 5.4 | signed-in limited read and write |
| AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | 5.3 | pre-auth limited disclosure |
| AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N | 5.3 | race condition on a balance, coupon or quota |
| AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N | 4.9 | admin-only read of sensitive data |
| AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N | 4.3 | signed-in limited disclosure |
| AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N | 4.3 | plain open redirect, limited CSRF |
| AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N | 3.8 | admin-only limited read and write |
| AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N | 3.7 | hard-to-exploit limited disclosure |

## 3. Verifier: final severity from the score

| CVSS score | `severity` |
|---|---|
| 9.0 to 10.0 | critical |
| 7.0 to 8.9 | high |
| 4.0 to 6.9 | medium |
| 0.1 to 3.9 | low |
| no attack shown (hygiene only) | info, with `cvss` left out (`indra review check` does not ask for `cvss` when `severity` is `info`) |

For `needs-runtime`, score the attack as if it works, and say in `verification.rationale` which
metric rests on the unconfirmed step.

## 4. Chains

A chain's severity comes from what the whole chain gives the attacker, read from the table in
section 1 with the reachability of its FIRST step. It is never lower than its strongest member.
A first step that needs "any account" uses the "Any signed-in user" column, also when registration
is open.

## 5. Confidence bands

| Band | Use it when all of these are true |
|---|---|
| 90 to 100 | you read every hop in the source; no guard exists on the path, or the guard is shown to fail with a named bypass; the entry point is registered |
| 70 to 89 | every hop read, but one fact is inferred from convention (a decorator's behaviour, a default setting) and cited |
| 50 to 69 | one hop or one guard was not read: dynamic dispatch, middleware or configuration outside the repository |
| 20 to 49 | attacker control or reachability is assumed, not shown |
| 0 to 19 | refuted: a guard holds. Use with `status: false-positive` |

The hunter ends `evidence` with a `Not checked:` line. The verifier removes that line only after
checking what it names.
