---
name: sh-kb-race-conditions
description: "Knowledge base for finding race conditions and TOCTOU flaws - concurrent requests exploiting non-atomic check-then-act logic (double-spend, limit bypass, single-use token reuse, balance manipulation, file TOCTOU). Use when hunting concurrency/business-logic race bugs. CWE-362/367/366, OWASP A04:2021-Insecure Design."
---

# Race Conditions & TOCTOU - Hunter Knowledge Base

A gap between checking a condition and acting on it lets concurrent requests slip through: spend a coupon
twice, withdraw more than the balance, bypass a rate/quota limit, or swap a file between check and use.
These are logic bugs - reason about interleavings, not just about a dangerous sink.

## Classic patterns to hunt
- **Check-then-act on shared state** without a lock/transaction/atomic op: read balance -> if enough ->
  subtract; check "coupon unused" -> mark used; check "invite not redeemed" -> redeem.
- **Limit/quota bypass**: "only once" / "max N" enforced by a non-atomic read+increment; parallel requests
  all pass the check before any writes. Includes failed-login/OTP attempt counters (brute-force lockout bypass).
- **Single-use tokens**: password-reset, email-verify, magic-link, invite, OTP, refresh-token rotation, CSRF
  or nonce values validated and then deleted in a separate step; parallel use succeeds N times.
- **Financial double-spend**: withdraw/transfer/refund/gift-card without row locking or a DB constraint.
- **Uniqueness without a constraint**: signup email/username, "one vote per user", "one trial per account"
  checked by SELECT then INSERT (`get_or_create`/`firstOrCreate` without a unique index is racy).
- **Partial construction**: an object is created, then secured in a later statement (role, owner, MFA flag,
  ACL); a concurrent request in the gap sees the insecure state. Same for multi-step state machines.
- **TOCTOU on filesystem** (CWE-367): `os.path.exists`/`access()` then `open()`; symlink swapped in between;
  predictable temp names (`tempnam`, `mktemp`-style) instead of exclusive create.
- **Idempotency gaps**: retry, replay, duplicate webhook delivery or at-least-once queue redelivery causes
  duplicate side effects (no idempotency key or dedupe table).
- **Shared mutable state across requests**: per-request data in a singleton/static/module-level variable
  (Spring controller or service fields, Express module globals, Python module dicts), leaking one user's
  data or privileges into another concurrent request.
- **Multi-instance blind spot**: an in-process lock (`threading.Lock`, `sync.Mutex`, Java `synchronized`)
  does not protect across workers, pods or servers; the DB or a distributed lock must enforce it.

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`. This class has no sink to grep: the work list
is the list of **limited things**.

1. **List the limited things.** Find handlers that spend, claim or count something:
   `G 'balance|credit|wallet|withdraw|transfer|payout|refund|redeem|coupon|voucher|promo|gift|quota|limit|stock|inventory|seat|reserve|claim|invite|token|otp|verify|vote|like|follow|attempt|used|consumed|remaining|count *[-+]= *1' .`
   One work-list row per operation: `file:line`, what is limited (money, single-use code, stock, attempts,
   uniqueness of a name).
2. **Write the check and the act.** For each row copy two lines: the line that **checks** the limit (reads the
   balance, the `used` flag, the count, "does it exist") and the line that **acts** (writes the new balance,
   marks used, inserts the row, sends the money or email).
3. **Is check-and-act one atomic step?** Answer with the line that proves it, or `no`:
   - a single conditional write: `UPDATE ... SET x = x - ? WHERE id = ? AND x >= ?`, `... WHERE used = 0`, with
     the affected row count checked;
   - a row lock taken before the check: `SELECT ... FOR UPDATE`, `select_for_update()`, `with_for_update()`,
     `lock!`, `LockModeType.PESSIMISTIC_WRITE`, `lockForUpdate()`;
   - a database constraint that makes the second write fail: unique index, check constraint (`balance >= 0`);
   - a lock shared by all servers (Redis `SET NX` with expiry, advisory lock) held across check and act;
   - optimistic locking with a version column that is checked on write.
   `G 'FOR UPDATE|select_for_update|with_for_update|lockForUpdate|PESSIMISTIC|\.lock!?|advisory|SET.*NX|setnx|UNIQUE|unique *= *True|unique: *true|@Version|version *=|SERIALIZABLE|atomic|transaction' .`
4. **Do not count these as atomic:** a transaction alone at the default isolation level (two transactions can
   both read the old value); a lock object inside one process (`threading.Lock`, `synchronized`, `Mutex`) when
   the service runs more than one worker or replica; a check in application code "right before" the write.
5. **Order of side effects.** Is the irreversible action (payout, email, grant, external call) done before
   the row is marked consumed? Write the two line numbers. Acting first makes the window wider.
6. **Uniqueness without a constraint.** For "check that the name, email or slug is free, then insert", look
   in the migrations or model for a unique index. No index goes to the decision table.
7. **File system check-then-use.** `G 'os\.path\.exists|os\.access|isfile|File\.exist|stat\(|mktemp|/tmp/' .`
   A check on a path followed by open, write or delete of the same path in a folder other users can write.
8. **Second-order and partial state.** Multi-step flows (create order, then pay, then confirm): can step 3 be
   sent twice, or sent while step 2 is still running? Objects readable between creation and the moment their
   owner or permissions are set.
9. **Variants and ledger.** For each candidate, repeat steps 2 to 5 for every other operation on the same
   table or model. Write one `attempts.md` block per work-list row, including clean ones.

## Finding or not (decision table)

Take the first row that matches.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | Check and act are separate statements, step 3 answer is `no`, and the thing is money, credit, stock or a single-use code | candidate, 80+ |
| 2 | Same as row 1 but only a transaction at default isolation or an in-process lock stands between | candidate, 50 to 79 (80+ when the deployment config shows several workers or replicas) |
| 3 | Attempt counter (login, OTP, reset) read, compared, then incremented in separate statements | candidate, 50 to 79 |
| 4 | "Is it free?" check then insert, with no unique index on the column | candidate, 50 to 79 |
| 5 | Side effect happens before the row is marked consumed, and row 1 or 2 also matches | raise that candidate by one band and say so |
| 6 | File check then use on a path in a shared or world-writable folder, in code that runs with more privilege than the other writer | candidate, 50 to 79 |
| 7 | A single conditional write with the row count checked | clean (name the line) |
| 8 | Row lock before the check, or a unique or check constraint that makes the second write fail | clean (name the line or migration) |
| 9 | A distributed lock or version check covers check and act | clean (name the line) |
| 10 | The operation is idempotent (the second run changes nothing) | clean (say why) |
| 11 | The write goes through a stored procedure, an ORM helper or a service you could not read | inconclusive: name it |
| 12 | Otherwise | inconclusive: say which of steps 2 to 5 has no answer |

## Worked example

`app/coupons.py` and `app/wallet.py`:

```python
# app/coupons.py
11  @bp.route("/coupons/redeem", methods=["POST"])
12  def redeem():
13      code = request.json["code"]
14      coupon = db.execute("SELECT * FROM coupons WHERE code = ?", (code,)).fetchone()
15      # one use per coupon
16      if coupon["used"]:
17          abort(409)
18      db.execute("UPDATE accounts SET credit = credit + ? WHERE id = ?", (coupon["value"], g.user.id))
19      db.execute("UPDATE coupons SET used = 1 WHERE code = ?", (code,))
20      return "", 204

# app/wallet.py
30  def withdraw(account_id, amount):
31      cur = db.execute(
32          "UPDATE accounts SET credit = credit - ? WHERE id = ? AND credit >= ?",
33          (amount, account_id, amount))
34      if cur.rowcount != 1:
35          abort(402)
```

The queries are parameterized and the logic reads correctly, so a reader with no method passes both.

- `redeem`: step 2, check `coupons.py:16`, act `coupons.py:19`. Step 3: `no` (plain SELECT at 14, the UPDATE
  at 19 has no `AND used = 0`, no lock, no constraint found). Step 5: credit added at 18, before the mark at 19.
  Row 1, raised by row 5: candidate, 80+.
- `withdraw`: one conditional UPDATE (line 32) with `rowcount` checked (line 34). Row 7: clean.

```json
{"id": "SH-RACE-CONDITIONS-001", "class": "race-conditions", "title": "Coupon redemption checks 'used' and marks it in separate statements with no lock", "severity": "high", "cwe": ["CWE-362", "CWE-367"], "owasp": ["A04:2021-Insecure Design"], "file": "app/coupons.py", "line": 16, "source": "Two or more concurrent POST /coupons/redeem requests with the same code", "sink": "app/coupons.py:18 credit added to the account once per request", "data_flow": [{"file": "app/coupons.py", "line": 14, "note": "coupon row read with a plain SELECT (no FOR UPDATE)"}, {"file": "app/coupons.py", "line": 16, "note": "if coupon['used'] check: every concurrent request sees used = 0"}, {"file": "app/coupons.py", "line": 18, "note": "credit added to the balance before the coupon is marked"}, {"file": "app/coupons.py", "line": 19, "note": "UPDATE coupons SET used = 1 has no WHERE used = 0 guard and its row count is not checked"}], "why_it_matters": "A single-use coupon can be redeemed many times by sending the request in parallel, adding credit each time.", "payload": "Send 20 identical POST /coupons/redeem {\"code\": \"WELCOME10\"} requests at the same moment (one connection, HTTP/2 or last-byte sync)", "mitigation": "Make the claim atomic and do the credit only if it won: UPDATE coupons SET used = 1 WHERE code = ? AND used = 0, then continue only when the affected row count is 1, inside one transaction.", "evidence": "app/coupons.py:16\n    if coupon[\"used\"]:\napp/coupons.py:19\n    db.execute(\"UPDATE coupons SET used = 1 WHERE code = ?\", (code,))\nNot checked: whether a unique constraint on a redemptions table exists in the migrations (none found by grep 'UNIQUE').", "confidence": 80, "status": "candidate"}
```

```
## [race-conditions] app/wallet.py withdraw - run-20260101-000000 #2
- technique: wrote the check line and the act line, then asked whether they are one atomic step
- scope: app/wallet.py withdraw
- result: clean
- notes: single conditional UPDATE at app/wallet.py:32 (credit >= ?), rowcount checked at :34
```

Most races cannot be proven from code alone. The verifier usually sets `needs-runtime` and the PoC says how
many parallel requests to send and what result shows the race.

## Severity for this class

| What the race gives | Severity |
|---|---|
| Money or credit created or spent twice, with no upper bound | critical |
| Single-use codes, coupons, invites or stock claimed several times; limits bypassed with real value | high |
| Brute-force limits bypassed (OTP, login attempts) | high |
| Duplicate records, counters off by a few, with no value gained | medium or low |
| File system check-then-use leading to privilege gain | high |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sinks / patterns (grep targets)
Non-atomic sequences: a SELECT/read followed by an UPDATE/write of the same field without a transaction,
`SELECT ... FOR UPDATE`, optimistic-lock version, or atomic DB op. Grep near money/credits/quota/inventory:
`balance|credit|quota|limit|coupon|voucher|stock|inventory|redeem|withdraw|transfer|token.*used|attempts`.
Read-modify-write idioms: `x = get(); x.n -= 1; save()`, `obj.field = obj.field + 1`, `if (!used) { used = true }`,
`await` between a check and a write in Node (async interleaving even on one thread). Filesystem:
`os.path.exists|access\(|stat\(|File.exists` shortly before `open(`. Look for **absence** of the guards by stack:
- Django `select_for_update`, `F()` expressions, `transaction.atomic`; Rails `with_lock`/`lock!`/`lock_version`;
  Laravel `lockForUpdate`, `DB::transaction`, `increment()`; Spring `@Version`/`@Lock`/`FOR UPDATE`;
  Go `UPDATE ... WHERE x > 0` with `RowsAffected` checked; Mongo `findOneAndUpdate`/`$inc` with a filter;
  Redis `SETNX`/`INCR`/Lua or `WATCH`; unique indexes. A bare `@Transactional`/`atomic()` is **not** enough:
  default isolation (READ COMMITTED on PostgreSQL/Oracle, REPEATABLE READ on MySQL InnoDB) still allows two
  transactions to both read the old value and both write.

## PoC / evidence
- Describe the interleaving: "N parallel `POST /redeem` requests, all read `used=false` before any writes
  `used=true`, so all N succeed." Show the non-atomic code path.
- Practical PoC: fire many concurrent identical requests (e.g. 20-50 in parallel) and observe the invariant
  broken (balance negative, coupon used twice). Often `needs-runtime` to fully confirm.
- **Tightening the race window**: naive parallel requests over separate TCP connections suffer network
  jitter that can hide a narrow window. Over HTTP/2, a "single-packet attack" (send 20-30 request streams
  in one TCP packet so the server receives them effectively simultaneously) removes that jitter; over
  HTTP/1.1 a "last-byte sync" (send all but the final byte of each request, then release the final bytes
  together) achieves the same effect. Tools: Burp Repeater's parallel "group" send, or Turbo Intruder
  (`engine=Engine.BURP2`, `concurrentConnections=1`). When racing **multiple different endpoints** (e.g.
  check-balance vs. spend), pre-warm each connection with a throwaway request first so backend processing
  times align, since cross-endpoint timing skew is a common reason an otherwise-real race fails to trigger.

## Variant hunting
- Once one non-atomic redeem/spend is found, grep the same read-modify-write idiom on every counter and flag
  in the codebase (credits, votes, invites, trials, stock, attempt counters).
- Check sibling paths to the same state: web vs mobile API vs admin vs webhook vs batch job, and v1 vs v2
  handlers; one may use the atomic form while another does not.
- Look for the same helper (`consume_token`, `apply_coupon`, `debit`) and its callers; a fixed helper with a
  second code path that bypasses it is common.
- Any "revoke/delete/disable" followed by use (session logout, permission removal, token delete) can race the use.

## False-positive filters
- The critical section is atomic: single `UPDATE ... SET x=x-1 WHERE x>0` (check in the WHERE, and the affected-
  row count is checked), DB unique constraint / `SELECT ... FOR UPDATE`, optimistic locking (version column
  with retry or failure), `INSERT ... ON CONFLICT`, or an explicit lock/mutex/serializable transaction covering
  check+act on the **same** shared store all instances use.
- The resource isn't shared across requests, or the operation is naturally idempotent and bounded.
- A single-writer queue / actor serializes the operation.
- Evidence for a real finding: a read and a dependent write in separate statements with no row lock or
  constraint, a reachable concurrent entry point, and a concrete invariant that breaks (name it). If only a
  harmless duplicate results (no value, no privilege), report low or drop it.

## CWE / OWASP / severity
CWE-362 (race), CWE-367 (TOCTOU), CWE-366. OWASP A04:2021 (Insecure Design). Financial/limit bypass ->
**high/critical** by value; filesystem TOCTOU -> high if it leads to privilege gain.

## Chaining hints
Race to bypass a spend/limit -> monetary loss; combine with `access-control` (race a permission change);
TOCTOU file swap -> `path-traversal`/privilege escalation; OTP/lockout race -> `auth` brute force.
Often amplifies an otherwise-bounded feature.

## Detection signals (for defenders)
- **Web/proxy/API gateway logs** (timestamp to the millisecond, client IP, session/user id, route, status):
  many requests to a state-changing route from one session or token inside a very short window (tens of
  requests within tens of milliseconds), often on a single HTTP/2 connection, with several 2xx on a route
  that should succeed once (redeem, withdraw, verify, apply-coupon).
- **Application and database logs** (need business event ids and unique-violation/deadlock/serialization
  errors): a single-use object with more than one success event; spikes of unique-constraint, deadlock or
  serialization-failure errors on one table; ledger or inventory reconciliation showing a negative balance,
  stock below zero, or credits issued above the plan.
- **Behavior-based ideas**: (1) alert when the count of successful single-use operations per object id
  (token, coupon, invite) exceeds 1; (2) alert when one principal issues more than N identical mutating
  requests to the same route within a 1 second window, then check the downstream event count.
- **Filesystem races**: audit/EDR events showing a path replaced by a symlink between a privileged process's
  stat and open, or rapid create/unlink/symlink loops by an unprivileged user in a directory a privileged
  service reads.
- ATT&CK: T1190 Exploit Public-Facing Application. Business-logic abuse has no precise technique id; omit one.

## Mitigation
Make check-and-act atomic: guard in the UPDATE `WHERE` and check rows affected, use DB constraints/unique
indexes, row locking (`SELECT ... FOR UPDATE`) or optimistic locking, serializable transactions, idempotency
keys for retried mutations, atomic counters for quotas, and consume single-use tokens with one atomic
delete/update before acting. Use a distributed lock only when the DB cannot enforce it. Avoid `exists`-then-
`open`; open directly with exclusive-create/no-follow flags and handle errors.
