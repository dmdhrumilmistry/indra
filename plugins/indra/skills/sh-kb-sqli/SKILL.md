---
name: sh-kb-sqli
description: "Knowledge base for finding SQL injection (and query-language injection). Use when hunting SQLi, or when a hunter/reviewer needs sources, sinks, detection queries, payloads, false-positive filters, detection signals, and remediation for injection into SQL/ORM raw queries. CWE-89, OWASP A03:2021-Injection."
---

# SQL Injection - Hunter Knowledge Base

SQLi happens when attacker-controlled input is placed into a SQL statement as **code** rather than
**data** - typically string concatenation/interpolation into a query instead of a bound parameter.

## When to hunt this
- Any code that builds SQL from variables: string concatenation, f-strings/template literals, `%`/`+`/`.format`.
- ORM "raw" escape hatches even when the ORM normally parameterizes.
- Dynamic query pieces attackers rarely expect to be bound: table/column names, `ORDER BY`, `LIMIT`,
  `IN (...)` lists, `LIKE` patterns, `GROUP BY`, `HAVING`, JSON path keys, search/filter DSLs that map
  user field names to columns.
- Reachability first: prioritize sinks reachable from an entry point in `codebase-map.json`.

## Procedure (do these in order)

Work through every step. Write each hit into your work list as `file:line`, and close each one as
`found`, `clean` or `inconclusive` before you finish.

1. **Find the execution calls.** Run (add `-i` for mixed case; the Graft form is `graft grep "<same pattern>" --json`):

   ```bash
   grep -rnE "execute\(|executemany\(|\.query\(|\.raw\(|Raw\(|whereRaw|orderByRaw|selectRaw|havingRaw|\.literal\(|createNativeQuery|createQuery\(|FromSqlRaw|ExecuteSqlRaw|find_by_sql|exec_query|queryRawUnsafe|executeRawUnsafe|sp_executesql|EXECUTE IMMEDIATE" <source folders>
   ```

2. **Find SQL text built away from the call.** The dangerous line is often not the call line. Run:

   ```bash
   grep -rnEi "(select |insert into|update |delete from|order by|group by|where |limit )[^;]*[\"'] *(\+|%|\.format\()" <source folders>
   grep -rnEi "(f\"|f'|\`)[^\"'\`]*(select |insert into|update |delete from|order by)" <source folders>
   grep -rnE "Sprintf\([^)]*(SELECT|INSERT|UPDATE|DELETE|ORDER BY)" <source folders>
   ```

3. **Read each statement.** For every hit, read from the first line where the SQL text starts to the
   line that executes it. List every variable that is part of the **SQL text** (joined with `+`, `%`,
   `.format`, an f-string, `${}`, `#{}` in Ruby, `Sprintf`, or `${}` in MyBatis). Variables passed in a
   separate parameter list are bound and are not on this list. Empty list: close the hit as `clean`
   (parameterized) and go to the next hit.
4. **Trace each listed variable back** to where its value comes from. Stop at the first of: a request
   value, a database or file read, a constant, a cast. Write one hop per assignment: `file:line - what
   happens to the value`.
5. **Look for a guard on the way**: an integer cast, a lookup in a fixed allowlist, a comparison with
   fixed values, an identifier-quoting API. Then pick the row in the decision table.
6. **Second order.** When step 4 ended at a database or file read, find who writes that value:
   `grep -rnEi "insert into <table>|update <table>|\.<field> *=" <source folders>`. If a user can set it
   (registration, profile, import, upload), treat it as a request value, add the write as the first hop,
   and go back to step 5.
7. **Helpers.** When the SQL fragment is built in a helper (`build_where`, `sort_clause`, a base
   repository method), run `grep -rn "<helper name>(" <source folders>`. Every caller is its own work
   item: repeat steps 4 and 5 for the arguments each caller passes.
8. **Siblings and variants.** For each candidate, grep the same expression shape (the same helper, the
   same `ORDER BY " +`) and open the sibling handlers of the same resource (list, search, export, count,
   the admin and the API version). Log each sibling as `found` or `clean`.
9. **Log.** Append one `attempts.md` block per file you covered, clean ones included, naming the guard
   that makes a clean one clean.

## Finding or not (decision table)

Take the first row that matches.

| What the code shows | Outcome |
|---|---|
| A request value (or a stored value a user can set) is part of the SQL text; no cast, allowlist or quoting API on the path | `candidate`, confidence 80+ |
| Same, in an identifier position (`ORDER BY`, column, table, `LIMIT` as text) | `candidate`, confidence 80+ |
| Same, and the only guard is escaping quotes on a numeric or identifier position, a blocklist of words, a client-side check, or a Ruby regex with `^` and `$` | `candidate`, confidence 80+; name the weak guard |
| The fragment comes from a helper, at least one caller passes a request value, and you could not read every caller | `candidate`, confidence 50 to 79; list the callers you read |
| The value comes from a database or file read and you could not find who writes it | `candidate`, confidence under 50, or `inconclusive: writer of <table.field> not found` |
| Every variable is a bound parameter: `%s` or `?` or `:name` with a separate parameter list, MyBatis `#{}`, a Prisma `$queryRaw` tagged template, `FromSqlInterpolated` | `clean`; note "parameterized" |
| The variable in the SQL text is an `int()` cast, a constant, an enum, or the result of a lookup in a fixed allowlist | `clean`; name the guard and its line |
| An ORM query builder with no raw fragment (`filter(...)`, `where({...})`) | `clean` for this class; if a whole request object is passed as the filter, note it for `access-control` |
| Otherwise | `inconclusive: <the file or function you could not read>` |

## Worked example

`app/reports.py`, lines 12 to 23. The call on line 22 has a parameter list, so a pattern matcher calls
it safe. The injection is two lines above it.

```python
12  @bp.route("/api/orders")
13  @login_required
14  def list_orders():
15      status = request.args.get("status", "open")
16      sort = request.args.get("sort", "created_at")
17      limit = int(request.args.get("limit", 50))
18      sql = (
19          "SELECT id, total, status FROM orders "
20          "WHERE status = %s ORDER BY " + sort + " LIMIT %s"
21      )
22      rows = db.execute(sql, (status, limit)).fetchall()
23      return jsonify([dict(r) for r in rows])
```

Step 3: variables in the SQL text: `sort` (line 20). `status` and `limit` are bound (line 22).

| Hop | Where | What happens to the value |
|---|---|---|
| 1 | app/reports.py:16 | `sort` read from the query string, no validation |
| 2 | app/reports.py:20 | concatenated into the `ORDER BY` clause |
| 3 | app/reports.py:22 | executed as part of the SQL text |

Decision table: request value, identifier position, no guard: row 2, `candidate`, confidence 80+.
The route needs a login (line 13), so severity is `high`. The finding line:

```json
{"id": "SH-SQLI-001", "class": "sqli", "title": "SQL injection through the sort parameter in ORDER BY of GET /api/orders", "severity": "high", "cwe": ["CWE-89"], "owasp": ["A03:2021-Injection"], "file": "app/reports.py", "line": 20, "source": "app/reports.py:16 request.args.get(\"sort\") - query parameter, any logged-in user", "sink": "app/reports.py:22 db.execute(sql, (status, limit)) - sort is part of the SQL text", "data_flow": [{"file": "app/reports.py", "line": 16, "note": "sort read from the query string, no validation"}, {"file": "app/reports.py", "line": 20, "note": "sort concatenated into the ORDER BY clause of the SQL text"}, {"file": "app/reports.py", "line": 22, "note": "SQL text executed; only status and limit are bound parameters"}], "why_it_matters": "Any logged-in user can put SQL in the ORDER BY clause and read other tables, such as users, one condition at a time.", "payload": "sort=(CASE WHEN (SELECT count(*) FROM users WHERE role='admin')>0 THEN id ELSE total END)", "mitigation": "Map the sort parameter through a fixed allowlist of column names (dict lookup with a default) before it joins the SQL text; keep status and limit as bound parameters.", "evidence": "app/reports.py:20\n\"WHERE status = %s ORDER BY \" + sort + \" LIMIT %s\"\nNot checked: whether the database user can read tables other than orders.", "confidence": 85, "status": "candidate"}
```

The safe near-twin still concatenates, so a pattern matcher flags it. The allowlist makes it clean:

```python
11  SORTABLE = {"created_at": "created_at", "total": "total", "status": "status"}
16      sort = SORTABLE.get(request.args.get("sort"), "created_at")
20          "WHERE status = %s ORDER BY " + sort + " LIMIT %s"
```

```
## [sqli] app/reports.py - 2026-01-15T10:22:00Z
- technique: grep execute( and ORDER BY concatenation; traced sort, status, limit in list_orders
- scope: app/reports.py list_orders (GET /api/orders)
- result: clean
- notes: sort goes through the fixed allowlist SORTABLE at app/reports.py:16 (dict lookup with default); status and limit are bound parameters; limit is int-cast at :17
```

## Severity for this class

| What the injection reaches | Severity |
|---|---|
| A route with no login; data can be read or changed | critical |
| Stacked queries or a database feature that runs commands or writes files | critical |
| A route that needs a login (any role) | high |
| Admin-only route, or blind-only access to low-value data | medium |
| The same, when a lower role can reach the admin function | high |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sources (untrusted input)
Request params/body/query/headers/cookies, path segments, uploaded content (CSV/Excel import rows), GraphQL
arguments, values from other services or queues, and anything from the entry-point inventory. Headers
logged into an audit/analytics INSERT (`User-Agent`, `X-Forwarded-For`, `Referer`) count. Also "stored"
sources: DB/file values that were themselves attacker-influenced (second-order SQLi), including usernames,
profile fields and filenames re-read by cron jobs, exports, reports and admin screens.

## Sinks by ecosystem (grep targets)
- **Python**: `cursor.execute(`, `cursor.executemany(`, `.execute(` on a DB conn; SQLAlchemy `text(`,
  `literal_column(`, `.from_statement(`, `session.execute(`, `engine.execute(`, `order_by(text(user))`;
  Django `.raw(`, `.extra(`, `RawSQL(`, `connection.cursor()`; FastAPI/Flask handlers using f-strings.
  Danger sign: a `%`, `+`, `f"..."`, or `.format(` inside the SQL string (`%` with a params list is safe).
- **JS/TS**: `db.query(`, `connection.query(`, `pool.query(`, `client.query(`, `sequelize.query(`
  (without `replacements`/`bind`), `Sequelize.literal(`, `knex.raw(`/`whereRaw`/`orderByRaw`,
  `$queryRawUnsafe`/`$executeRawUnsafe`/`Prisma.raw(` (Prisma), TypeORM `.query(`, `.where(\`...${x}\`)`,
  `.orderBy(userInput)`. Template literals with `${...}` inside SQL. Express `qs` parsing makes `?a[b]=1` an
  object, so a value expected to be a string may arrive as an object or array.
- **Java**: `Statement.execute*(`, `createStatement()` then `executeQuery(concat)`, `JdbcTemplate.query/update(concat)`,
  JPA/Hibernate `createQuery`/`createNativeQuery` with concat (HQL/JPQL injection too), Spring Data `Sort`
  or `JpaSort.unsafe` built from a request param, MyBatis `${}` (vs safe `#{}`), esp. in `ORDER BY`/`LIKE`/`IN`.
- **PHP**: `mysqli_query(`, `$pdo->query(`, `->exec(` with concatenation; `mysql_query(`; Laravel `DB::raw(`,
  `whereRaw(`, `selectRaw(`, `orderByRaw(`, `havingRaw(`, `DB::select(` with concat, `orderBy($request->col)`.
- **Go**: `db.Query(`/`db.Exec(`/`QueryRow(`/sqlx `Get`/`Select` where the query is built with
  `fmt.Sprintf`/`+`; GORM `db.Raw(`, `db.Exec(`, `Where("x = " + v)`, `.Order(userStr)`, `First(&o, "id = "+v)`.
- **Ruby**: `where("... #{}")`, `find_by_sql(`, `exec_query(`, `.where(user_str)`, and string args to `order`,
  `reorder`, `group`, `joins`, `from`, `select`, `pluck`, `update_all`, `delete_all`, `find_by("...")`.
- **.NET**: `SqlCommand(concat)`/`CommandText +=`, `ExecuteReader` with interpolated string; EF
  `FromSqlRaw(`/`ExecuteSqlRaw(` with an interpolated or concatenated string (`FromSqlInterpolated` binds);
  Dapper `Query(` with concat; Dynamic LINQ (`OrderBy(string)`, `Where(string)`) on user text.
- **DB side**: stored procedures building SQL: `EXEC(@sql)`, `sp_executesql` with concat, `EXECUTE IMMEDIATE`,
  PL/pgSQL `EXECUTE format('%s', ...)` (`%I`/`%L` or `quote_ident`/`quote_literal` are safe).

## Payloads / PoC templates (curated)
- Detection: `'` , `''` , `1' OR '1'='1` , `1) OR (1=1` , `admin'--` , `" OR ""="`.
- Boolean-blind: `1 AND 1=1` vs `1 AND 1=2` (differing responses).
- Time-blind: `1; WAITFOR DELAY '0:0:5'--` (MSSQL), `1 AND SLEEP(5)` (MySQL), `1; SELECT pg_sleep(5)--` (PG).
- UNION: `1 UNION SELECT NULL,version(),NULL--` (adjust column count/types).
- Error-based: `1 AND extractvalue(1,concat(0x7e,version()))` (MySQL).
- Second-order: store `x'--` via one endpoint, trigger the vulnerable query via another.
- Non-value positions: `ORDER BY (CASE WHEN 1=1 THEN id ELSE name END)` vs `1=2` (ordering differs = injectable).
See `<skills_root>/sh-kb-sqli/references/cheatsheet.md` (the `references` folder next to this file) for per-DB detail and `ORDER BY`/`LIKE`/`IN` injection variants.

## Variant hunting
- Once one sink is found, grep for the **same helper** and every caller of it; fix gaps are per-helper.
- Grep the same construction idiom repo-wide (same `f"SELECT`, same `Sprintf`, same `${}` position).
- Walk sibling endpoints of the same resource (list/search/export/report/admin/CSV) - the list endpoint is
  often parameterized while `sort`, `filter`, `export` and `search` on the same resource are not.
- Compare the same query in the REST, GraphQL, gRPC, and legacy/v1 handlers, and in background jobs.
- Look for copy-pasted repository/DAO classes and for query builders accepting a user `field`/`op` pair.
- For a second-order hit, list every reader of the tainted column (reports, emails, exports, cron).

## False-positive filters (do NOT flag)
- Fully **parameterized** queries: `execute("... WHERE id = %s", [id])`, `?`/`:name` placeholders,
  Prisma `$queryRaw` tagged template (safe) vs `$queryRawUnsafe` or `$queryRaw(string)` (unsafe), MyBatis `#{}`.
- The interpolated value is a **constant/enum/int-cast** the attacker cannot control, or is validated
  against an allowlist (e.g. sort column checked against a fixed set, direction compared to `asc`/`desc`).
- ORM query builders (`.filter(User.id==id)`, `.where({id})`) that bind under the hood. Passing a user dict
  as `filter(**d)` or `where(obj)` is a field/operator-selection issue, not SQL injection, unless keys reach raw SQL.
- Identifiers quoted via a proper quoting API (e.g. `psycopg2.sql.Identifier`, knex `??`).
- Evidence for a real finding: the exact line where tainted text joins the SQL string, no cast/allowlist
  between source and sink, and the value type (string, not int) permits a quote or keyword.
- Incomplete fixes that still count: quote escaping (`addslashes`, `replace("'", "''")`) on a numeric or
  identifier position, blocklists of `--`/`union`, a cast on one code path but not its sibling, a Ruby
  regex guard using `^...$` (line anchors) rather than `\A...\z`, validation done only client-side.

## CWE / OWASP
CWE-89 (SQLi), CWE-943 (NoSQL/query injection). OWASP **A03:2021-Injection**. Severity: use the table in
"Severity for this class" above.

## Chaining hints
- SQLi -> read credential/secret tables -> auth bypass / account takeover.
- SQLi write -> stored XSS or config poisoning.
- SQLi -> read files (`LOAD_FILE`, `COPY ... FROM PROGRAM`) -> RCE on some DBs; -> SSRF via DB features.
- Feeds chains with `secrets`, `auth`, `access-control`.

## Detection signals (for defenders)
- **Web/WAF/proxy logs** (URL, query string, POST body, status, response bytes, latency): bursts of 500s or
  DB-error text on one parameter; one client trying many quote/keyword variants on the same field; response
  size or latency that swings with a single parameter (boolean/time-blind probing); very long or
  keyword-heavy values in fields that are normally short ids.
- **Database audit/query logs** (pgaudit, MySQL audit or general log, MSSQL audit/Extended Events; need
  app account, statement text, error code, duration): syntax-error counts per app account; the app account
  reading `information_schema`, `pg_catalog`, `sqlite_master` or `sys.*` when it never does; statements that
  change shape (new `UNION`, extra subselects, stacked statements); sleep/delay functions in statement text.
- **Behavior-based ideas**: (1) baseline the set of normalized statement templates each app account runs,
  alert on a never-seen template or on catalog-table access by that account; (2) alert when a single
  source's request-latency standard deviation on one endpoint jumps while the parameter value varies
  (time-based extraction), independent of any payload string.
- **EDR/host**: database server process (`mysqld`, `postgres`, `sqlservr`) spawning a shell or interpreter;
  new files written by the DB service into web roots (`INTO OUTFILE`, `COPY ... TO`).
- **Egress/DNS**: DB host making DNS or HTTP requests to unfamiliar domains (out-of-band exfil).
- ATT&CK: T1190 Exploit Public-Facing Application; T1059 Command and Scripting Interpreter (DB-spawned
  shell); T1565 Data Manipulation (injected writes).

## Mitigation (put a specific one on each finding)
Use parameterized queries / prepared statements for values; for identifiers use an allowlist or the
driver's identifier-quoting API; least-privilege DB accounts (no file, exec, or catalog-wide rights);
ORM safe APIs; turn off multi-statement execution where the driver offers it. Never concatenate input
into SQL, and do not rely on escaping or blocklists.
