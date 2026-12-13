# Worked example: one small review, every file

Copy the shapes on this page. It is a complete miniature run of the pipeline on two files, for the
class `sqli`. Every agent prompt points here. The run directory is
`/srv/shop/.security-harness/run-20260101-120000/`, the target `/srv/shop`.

## The code under review

`app/users.py`:

```python
 1  from flask import Blueprint, jsonify, request
 2
 3  from app.db import get_db
 4
 5  bp = Blueprint("users", __name__)
 6
 7  SORT_COLUMNS = {"name": "name", "joined": "created_at"}
 8
 9
10  @bp.route("/users/search")
11  def search_users():
12      term = request.args.get("q", "")
13      db = get_db()
14      sql = "SELECT id, name, email FROM users WHERE name LIKE '%" + term + "%'"
15      rows = db.execute(sql).fetchall()
16      return jsonify([dict(r) for r in rows])
17
18
19  @bp.route("/users/sorted")
20  def sorted_users():
21      column = SORT_COLUMNS.get(request.args.get("by", "name"), "name")
22      limit = int(request.args.get("limit", "20"))
23      db = get_db()
24      sql = f"SELECT id, name FROM users ORDER BY {column} LIMIT ?"
25      rows = db.execute(sql, (limit,)).fetchall()
26      return jsonify([dict(r) for r in rows])
```

`app/db.py` line 14: `return get_db().execute("SELECT id, name FROM users WHERE id = ?", (user_id,)).fetchone()`

## Recon: the entries in `codebase-map.json`

Neither route has a login decorator and no `before_request` hook exists, so `auth_required` is `false`.

```json
"entry_points": [
  { "kind": "http-route", "method": "GET", "path": "/users/search", "handler": "users.search_users", "file": "app/users.py", "line": 10, "auth_required": false },
  { "kind": "http-route", "method": "GET", "path": "/users/sorted", "handler": "users.sorted_users", "file": "app/users.py", "line": 19, "auth_required": false }
],
"dangerous_sinks": [
  { "class": "sqli", "symbol": "db.execute", "file": "app/users.py", "line": 15 },
  { "class": "sqli", "symbol": "db.execute", "file": "app/users.py", "line": 25 },
  { "class": "sqli", "symbol": "execute", "file": "app/db.py", "line": 14 }
]
```

## Hunt: the hit list, the trace table, the answers

Hit list, saved to `hits-sqli.txt` before judging anything (one outcome is added to each line later):

```
app/users.py:15  db.execute(sql)            -> SH-SQLI-001
app/users.py:25  db.execute(sql, (limit,))  -> SH-SQLI-002 (unsure: f-string builds the query)
app/db.py:14     execute("... id = ?", ...) -> guarded: placeholder and tuple on app/db.py:14
```

Trace table for the first hit (sink to source):

| Hop | file:line | What happens to the value |
|---|---|---|
| 1 | app/users.py:12 | read from query parameter `q`: passed, no validation |
| 2 | app/users.py:14 | concatenated into the SQL text inside quotes: transformed, no escaping |
| 3 | app/users.py:15 | the text runs with no parameters: sink |

Questions: attacker controls the source? yes (query string, no login). Guard on the path? no. Sink
reached with the value? yes. Decision table row "yes / no guard / yes": **candidate**, confidence 90.

For the second hit the answers are: source yes; guard yes (`SORT_COLUMNS.get` on line 21); guard holds?
the hunter read the dict and saw fixed values but did not rule out every bypass class, so it filed a
candidate at confidence 40 and said so. That is correct behaviour: the verifier settles it.

## Hunt: the lines appended to `findings.jsonl`

```json
{"id":"SH-SQLI-001","class":"sqli","title":"SQL injection in user search through the q parameter","severity":"high","cwe":["CWE-89"],"owasp":["A03:2021-Injection"],"file":"app/users.py","line":15,"source":"app/users.py:12 query parameter q","sink":"app/users.py:15 db.execute(sql) with no parameters","data_flow":[{"file":"app/users.py","line":12,"note":"q read from the query string, passed unchanged"},{"file":"app/users.py","line":14,"note":"concatenated into the SQL text inside single quotes, no escaping"},{"file":"app/users.py","line":15,"note":"executed as SQL with no bound parameters"}],"why_it_matters":"Anyone on the network can read every row of the users table, including e-mail addresses, without logging in.","payload":"x' UNION SELECT id, name, email FROM users--","mitigation":"Use a placeholder: db.execute(\"SELECT id, name, email FROM users WHERE name LIKE ?\", ('%' + term + '%',))","evidence":"app/users.py:14\n    sql = \"SELECT id, name, email FROM users WHERE name LIKE '%\" + term + \"%'\"\napp/users.py:15\n    rows = db.execute(sql).fetchall()\nNot checked: whether a proxy in front of the app filters quotes (nothing in the repo shows one).","confidence":90,"status":"candidate","threats":[],"chained_with":[]}
{"id":"SH-SQLI-002","class":"sqli","title":"ORDER BY column built with an f-string in sorted users","severity":"medium","cwe":["CWE-89"],"owasp":["A03:2021-Injection"],"file":"app/users.py","line":25,"source":"app/users.py:21 query parameter by","sink":"app/users.py:25 db.execute(sql, (limit,))","data_flow":[{"file":"app/users.py","line":21,"note":"by is looked up in SORT_COLUMNS, unknown keys fall back to name"},{"file":"app/users.py","line":24,"note":"the looked-up column name is placed in the SQL text with an f-string"},{"file":"app/users.py","line":25,"note":"executed; limit is bound as a parameter"}],"why_it_matters":"If the column name could be influenced, an attacker could change the query that lists users.","payload":"by=name; DROP TABLE users","mitigation":"Keep the allowlist lookup; never place the raw parameter in the SQL text.","evidence":"app/users.py:24\n    sql = f\"SELECT id, name FROM users ORDER BY {column} LIMIT ?\"\nNot checked: whether SORT_COLUMNS can be changed at run time.","confidence":40,"status":"candidate","threats":[],"chained_with":[]}
```

Each object is ONE line in the file. `evidence` quotes the file exactly, with `path:line` above each
quoted line. `indra review check` compares those quoted lines with the file.

## Hunt: the blocks appended to `attempts.md`

```
## [sqli] app/users.py - 2026-01-01T12:04:10Z
- technique: grep "execute\(" and "f\"SELECT|\" \+ |% \(" over app/, hits saved in hits-sqli.txt, each traced to its route
- scope: app/users.py GET /users/search, GET /users/sorted; hits-sqli.txt
- result: found: SH-SQLI-001, SH-SQLI-002
- notes: SH-SQLI-002 is low confidence (allowlist on line 21). Variant search for the same concatenation shape found no other call site.

## [sqli] app/db.py - 2026-01-01T12:05:30Z
- technique: read every execute() call in app/db.py
- scope: app/db.py find_user
- result: clean
- notes: app/db.py:14 uses a ? placeholder with a tuple; no string building. Bypass classes ruled out: one path only (single call shape), type confusion (driver binds any type).
```

## Verify: the lines written to `verified.jsonl`

Every candidate is written again, with a verdict. The first is verified, the second refuted.

```json
{"id":"SH-SQLI-001","class":"sqli","title":"SQL injection in user search through the q parameter","severity":"high","cvss":{"score":7.5,"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},"cwe":["CWE-89"],"owasp":["A03:2021-Injection"],"file":"app/users.py","line":15,"source":"app/users.py:12 query parameter q","sink":"app/users.py:15 db.execute(sql) with no parameters","data_flow":[{"file":"app/users.py","line":12,"note":"q read from the query string, passed unchanged"},{"file":"app/users.py","line":14,"note":"concatenated into the SQL text inside single quotes, no escaping"},{"file":"app/users.py","line":15,"note":"executed as SQL with no bound parameters"}],"why_it_matters":"Anyone on the network can read every row of the users table, including e-mail addresses, without logging in.","payload":"x' UNION SELECT id, name, email FROM users--","poc":"Preconditions: none (no login).\nRequest: GET /users/search?q=x'%20UNION%20SELECT%20id,%20name,%20email%20FROM%20users--\nEffect: the query becomes SELECT id, name, email FROM users WHERE name LIKE '%x' UNION SELECT id, name, email FROM users--%'\nExpected result: HTTP 200 with a JSON array holding every user row, although no name contains x.","mitigation":"Use a placeholder: db.execute(\"SELECT id, name, email FROM users WHERE name LIKE ?\", ('%' + term + '%',))","evidence":"app/users.py:14\n    sql = \"SELECT id, name, email FROM users WHERE name LIKE '%\" + term + \"%'\"\napp/users.py:15\n    rows = db.execute(sql).fetchall()","confidence":95,"status":"verified","verification":{"verdict":"confirmed","rationale":"Each hop matches the source. The route app/users.py:10 has no auth decorator and the app has no before_request hook, so anyone reaches it. No escaping, cast or placeholder between line 12 and line 15. sqlite3 execute() runs one statement, so the impact is read access (C:H, I:N).","reproduced":true},"threats":[],"entry_point":"GET /users/search","reachability":"unauthenticated","chained_with":[]}
{"id":"SH-SQLI-002","class":"sqli","title":"ORDER BY column built with an f-string in sorted users","severity":"medium","cwe":["CWE-89"],"owasp":["A03:2021-Injection"],"file":"app/users.py","line":25,"source":"app/users.py:21 query parameter by","sink":"app/users.py:25 db.execute(sql, (limit,))","data_flow":[{"file":"app/users.py","line":21,"note":"by is looked up in SORT_COLUMNS, unknown keys fall back to name"},{"file":"app/users.py","line":24,"note":"the looked-up column name is placed in the SQL text with an f-string"},{"file":"app/users.py","line":25,"note":"executed; limit is bound as a parameter"}],"why_it_matters":"If the column name could be influenced, an attacker could change the query that lists users.","evidence":"app/users.py:24\n    sql = f\"SELECT id, name FROM users ORDER BY {column} LIMIT ?\"","confidence":5,"status":"false-positive","verification":{"verdict":"refuted","rationale":"Guard: app/users.py:21 replaces the parameter with a value from the constant dict SORT_COLUMNS at app/users.py:7, or with the literal name. The request value never reaches the SQL text. Bypass classes ruled out: wrong order (lookup happens before use), incomplete list (only dict values are used, not keys), one path only (single caller), type confusion (a list or missing value falls back to name), fail-open (the default is a fixed column). The dict is assigned once at import and never written again (grep SORT_COLUMNS: 2 hits, both read it).","reproduced":false},"threats":[],"entry_point":"GET /users/sorted","reachability":"unauthenticated","chained_with":[]}
```

## Chain: `chains.md` when there is nothing to chain

```
No chains: 2 candidates, both in class sqli on separate routes; neither gives what the other needs.
```

## Report: the finding's section in `reports/README.md`

```markdown
| ID | Severity | Class | Title | Status | CVSS | Location |
|---|---|---|---|---|---|---|
| SH-SQLI-001 | high | sqli | SQL injection in user search through the q parameter | verified | 7.5 | app/users.py:15 |

### SH-SQLI-001: SQL injection in user search through the q parameter

- **Severity:** high (CVSS 7.5, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`) - **Status:** verified - **Confidence:** 95
- **Where:** `app/users.py:15`, reached from `GET /users/search` without login
- **CWE / OWASP:** CWE-89 / A03:2021-Injection

**What happens.** Anyone on the network can read every row of the users table, including e-mail
addresses, without logging in.

**Data flow.**
1. `app/users.py:12` - q read from the query string, passed unchanged
2. `app/users.py:14` - concatenated into the SQL text inside single quotes, no escaping
3. `app/users.py:15` - executed as SQL with no bound parameters

**Payload.** `x' UNION SELECT id, name, email FROM users--`

**Proof of concept.**
(the `poc` field, in a code block)

**Verification.** confirmed: (the `verification.rationale` field)

**Fix.** Use a placeholder: `db.execute("SELECT id, name, email FROM users WHERE name LIKE ?", ('%' + term + '%',))`
```

SH-SQLI-002 appears only in the appendix "Refuted candidates", with its rationale.
