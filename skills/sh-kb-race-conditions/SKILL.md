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

## Detection recipe
1. Identify state-changing operations on shared/limited resources from `codebase-map.json`.
2. For each, read the handler: is the check-and-act **atomic**? (single UPDATE with a WHERE guard, DB
   constraint, row lock, or distributed lock?) If it's read-then-write across statements with no lock, flag.
3. Note whether the endpoint is reachable concurrently (most HTTP handlers are) and whether the guard works
   across replicas.
4. Check the side effect ordering: is the irreversible action (payout, email, grant) done before or after the
   state is marked consumed? Marking consumed **after** the side effect is the gap.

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
