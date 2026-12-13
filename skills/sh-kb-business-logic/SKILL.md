---
name: sh-kb-business-logic
description: "Knowledge base for finding business logic flaws - price, quantity and currency tampering, negative or overflowing amounts, coupon and credit reuse, skipped or reordered workflow steps, trust in client-computed values, per-request limits, refund abuse, and plan limits enforced only in the UI. Use when hunting rule-breaking bugs where no dangerous sink exists. CWE-840, CWE-841, CWE-602, CWE-472, CWE-799, CWE-190, OWASP A04:2021-Insecure Design."
---

# Business Logic Flaws - Hunter Knowledge Base

The code does exactly what it says, and what it says breaks the rules of the business. There is no sink to
grep. The method: **recover the intended invariant** (what must always be true), then look for the request,
order of calls, or input that makes it false. Scanners do not find these; reading for intent does.

## How to recover invariants
- Tests, fixtures and seed data: the assertions state the rules ("total equals sum of lines", "one trial per
  account", "refund <= amount paid").
- Docs, README, API specs, pricing page text, error messages and enum values (`PENDING -> PAID -> SHIPPED`).
- Money and entitlement models: orders, carts, invoices, ledgers, subscriptions, credits, points, quotas, roles.
- Write each invariant as one sentence, then ask: who enforces it, where, and on what data? An invariant
  enforced only in the browser, in one of two handlers, or per request rather than per account is the lead.

## Sub-classes
- **Client-trusted values**: price, discount, total, currency, shipping, tax, `is_premium`, `plan`, `role`,
  item ids with prices, or a "computed" field accepted from the request body, hidden form field or JWT claim
  the client can influence (CWE-602, CWE-472).
- **Numeric edge cases**: negative quantity or amount (credit instead of charge, reverse transfer), zero, huge
  values and integer overflow (CWE-190), fractional units, rounding and truncation that favour the user,
  decimal vs integer cents, float money, currency mismatch between cart, charge and payout.
- **Coupon, credit and reward abuse**: reuse of single-use codes, stacking incompatible discounts, applying a
  code after price lock, referral self-dealing (own second account), gift-card or store-credit loops, discount
  applied to the wrong or removed item, a code valid beyond its expiry, segment or minimum-spend rule.
- **Workflow and state machine violations** (CWE-841): calling a later step directly (confirm, ship, activate,
  download) without the earlier one (pay, verify, approve); going backwards (edit a locked order); skipping
  email or KYC verification; completing checkout with an unpaid or cancelled order; approve-own-request.
- **Limits enforced wrongly** (CWE-799): per-request not per-account or per-IP not per-user; counted on the
  list or UI but not the API; quota checked on create but not on import, clone, restore or bulk endpoints;
  trial or free-tier reset by re-signup, plan downgrade or delete-and-recreate.
- **Refund, cancel and chargeback abuse**: refund more than paid or twice, refund after a benefit was consumed,
  cancel after fulfilment, keep access after cancel, partial refunds that sum above the total, refund to a
  different instrument.
- **Plan and feature gating**: entitlement checked only by hiding a button, only at the front end, only on the
  web but not the mobile API, GraphQL or export path, or only at signup and not on downgrade.
- **Identity-adjacent logic**: reuse of an invite or approval across accounts, trust of a verified flag set by
  the client, account merge or email change that transfers balances or entitlements.
- **Information-for-money leaks**: price or stock oracle endpoints, enumerable discount codes, pre-release
  content reachable by id.

## When to hunt this
Checkout and cart, wallets and ledgers, subscriptions and billing, promotions and referrals, marketplaces and
payouts, booking and inventory, approvals and onboarding wizards, quotas and rate plans, voting and rewards.
Prioritise anything where a number changes hands or an entitlement is granted.

## Procedure (do these in order)

There is no sink to grep. You recover each rule, then look for a path that breaks it. Keep one table
in your notes with the columns `field | invariant | where written | checked on every path?`. Every row
ends as `found`, `clean` or `inconclusive`.

1. **List the fields that carry value.** Run (Graft form: `graft grep "<same pattern>" --json`):

   ```bash
   grep -rnEi "price|amount|total|subtotal|balance|credit|discount|coupon|voucher|refund|quantity|qty|stock|points|quota|limit|trial|plan|tier|status|state" <model and schema files>
   ```

   Write each one into the table under one of: `money` (price, total, balance, refund), `quantity`
   (qty, stock, seats), `state` (order, payment or subscription status), `limit` (quota, trial, rate,
   plan features).
2. **Write the invariant for each field in one sentence.** Take it from tests, seed data, docs, enum
   values and error messages (see "How to recover invariants" above). Examples: "the total is the sum
   of catalogue price times a positive quantity", "an order moves pending, paid, shipped and never
   back", "one trial per account", "refunds never exceed what was paid".
3. **Find every place the field is written.** Run
   `grep -rnE "\.<field> *=|<field> *[:=]|<field>=|set_<field>|update\(.*<field>" <source folders>`
   and list each writing function with the route or job that reaches it. Include bulk, import, clone,
   admin, API v1 and v2, mobile and webhook handlers.
4. **For each writing path, find where its inputs come from.** Mark each input `server` (looked up
   from the catalogue, the database or the session) or `client` (request body, query, header, a hidden
   form field, a value signed by nobody).
5. **Test each path against this list.** Answer yes or no for each line; a yes is a candidate:
   a. Can a `client` number be **negative**?
   b. Can it be **zero** where zero gives something for free?
   c. Can it be very large (**overflow**, or a quantity above stock or a limit)?
   d. Can the request be **repeated** and count twice (coupon, credit, refund, reward, trial)?
   e. Can a **step be skipped** (the handler does not check the current state before acting)?
   f. Can steps be **reordered** or done from a wrong state (cancel after ship, refund after refund)?
   g. Does the server use a **client-supplied total**, price, discount or flag instead of recomputing?
   h. Is a limit checked **per request** instead of per account, or only in one of several entry points?
6. **Check the state guard.** For each state change, read the handler for a check of the current state
   in the same statement as the update (`WHERE status = 'pending'`, a state-machine call). A read, an
   `if`, then a separate update: also hand it to `race-conditions`.
7. **Second order.** A value that was validated when stored can be changed later by another endpoint
   (edit the cart after the price was locked, change plan after the quota was computed). For each
   field, check that later readers use the stored server value and that editing paths re-validate.
8. **Siblings.** Compare the paths from step 3 two by two: create and update, web and API, single and
   bulk. One path that has the check and one that does not is a candidate with high confidence; cite
   the line of the check in the sibling.
9. **Log.** One `attempts.md` block per field group, naming the enforcement point that makes a clean
   one clean.

## Finding or not (decision table)

Take the first row that matches.

| What the code shows | Outcome |
|---|---|
| A `client` price, total, discount, role or entitlement flag is used as given (5g) | `candidate`, confidence 80+ |
| A `client` quantity or amount has no lower bound and is used in arithmetic that sets money or stock (5a, 5b) | `candidate`, confidence 80+ |
| A coupon, credit, refund, reward or trial can be applied again because nothing records the use in the same transaction (5d) | `candidate`, confidence 80+ |
| A state-changing handler acts without checking the current state, or can be called directly for a later step (5e, 5f) | `candidate`, confidence 80+ |
| A limit is enforced in one entry point and a sibling path creates the same resource without it (5h, step 8) | `candidate`, confidence 80+; cite both lines |
| No upper bound on a number, and you can show what it breaks (stock below zero, integer overflow in a fixed-width type) | `candidate`, confidence 50 to 79 |
| The rule looks unenforced on the server, but validation may live in a serializer, schema or middleware you could not find | `candidate`, confidence under 50, or `inconclusive: validator for <route> not found` |
| The server recomputes the value from its own data and ignores the client field | `clean`; name the line |
| A validator you read covers this route and rejects the value | `clean`; name the validator and where it is attached |
| The state is checked in the update statement, by a state-machine library or by a database constraint, on every path | `clean`; name it |
| Breaking the rule gains no money, entitlement or data | `clean`, or a note with severity info |
| Otherwise | `inconclusive: <the rule or path you could not confirm>` |

## Worked example

`shop/checkout.py`, lines 40 to 50. The server looks the price up itself and ignores any client
total, so a review that only asks "is the price recomputed?" calls it clean.

```python
40  @bp.route("/api/checkout", methods=["POST"])
41  @login_required
42  def checkout():
43      data = request.get_json()
44      items = data["items"]
45      total = sum(Product.get(i["id"]).price * i["qty"] for i in items)
46      if data.get("coupon"):
47          total -= Coupon.get(data["coupon"]).amount
48      order = Order.create(user=current_user, total=total, items=items)
49      charge(current_user, total)
50      return jsonify(order_id=order.id, total=total)
```

Table row: field `total` (`money`); invariant "the total charged is the sum of positive quantities
times the catalogue price, minus one valid coupon, and never below zero"; written at line 45.
Step 4: `price` is `server`; `qty` and `coupon` are `client`.
Step 5: a yes (negative `qty` on line 45); b yes (a coupon larger than the total, line 47);
d yes (line 47 does not mark the coupon used); g no.

| Hop | Where | What happens to the value |
|---|---|---|
| 1 | shop/checkout.py:44 | `items` read from the body; `qty` not validated |
| 2 | shop/checkout.py:45 | negative `qty` subtracts from `total` |
| 3 | shop/checkout.py:48 | order stored with the reduced total |
| 4 | shop/checkout.py:49 | customer charged the reduced total |

Decision table: row 2, `candidate`, confidence 80+. Goods for free: severity `high`. One finding per
broken rule: file the coupon reuse (5d) as `SH-BUSINESS-LOGIC-002`. The finding line for the first:

```json
{"id": "SH-BUSINESS-LOGIC-001", "class": "business-logic", "title": "Checkout accepts negative quantities, so a cart total can be reduced to zero or below", "severity": "high", "cwe": ["CWE-840"], "owasp": ["A04:2021-Insecure Design"], "file": "shop/checkout.py", "line": 45, "source": "shop/checkout.py:44 data[\"items\"] - JSON body, each item's qty comes from the client", "sink": "shop/checkout.py:49 charge(current_user, total) - the amount charged", "data_flow": [{"file": "shop/checkout.py", "line": 44, "note": "items read from the JSON body; qty is not validated"}, {"file": "shop/checkout.py", "line": 45, "note": "total = sum(price * qty): a negative qty subtracts from the total"}, {"file": "shop/checkout.py", "line": 48, "note": "order created with that total and those items"}, {"file": "shop/checkout.py", "line": 49, "note": "customer charged the reduced total"}], "why_it_matters": "A customer can add one line with a negative quantity to cancel out the price of the goods they want and pay nothing, or get a negative charge.", "payload": "{\"items\": [{\"id\": 7, \"qty\": 1}, {\"id\": 3, \"qty\": -4}]}", "mitigation": "Validate every line on the server: qty is an integer from 1 to a fixed maximum; reject the order otherwise. Refuse a total below the minimum charge before creating the order.", "evidence": "shop/checkout.py:45\ntotal = sum(Product.get(i[\"id\"]).price * i[\"qty\"] for i in items)\nInvariant broken: \"the total charged is the sum of positive quantities times the catalogue price\".\nNot checked: whether charge() rejects a zero or negative amount.", "confidence": 85, "status": "candidate"}
```

The safe near-twin validates each line and the result:

```python
44      items = data["items"]
45      for i in items:
46          if not isinstance(i["qty"], int) or not 1 <= i["qty"] <= 100:
47              abort(400)
48      total = sum(Product.get(i["id"]).price * i["qty"] for i in items)
```

```
## [business-logic] shop/checkout.py - 2026-01-15T12:35:00Z
- technique: invariant table for total; tested checkout() against violations a to h
- scope: shop/checkout.py checkout (POST /api/checkout); field total
- result: clean
- notes: qty must be an int from 1 to 100 (:46) before it is used (:48); price comes from Product.get (server); no client total is read. Coupon handling logged separately
```

## Severity for this class

| What breaking the rule gains | Severity |
|---|---|
| Money out or credit created at will, repeatable (payout, refund, balance) | critical |
| Goods or paid service for free or below price, or another customer's money or stock affected | high |
| A paid limit, trial or plan feature bypassed | medium |
| A small discount, a cosmetic rule, or something only an administrator can do | low |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sources
Every client-controlled field that carries a number, id, state or flag: JSON and form bodies, query strings,
headers, cookies, JWT claims, webhook payloads from partners, import files (CSV, XLSX), GraphQL variables,
and the **order and timing** of requests, which is also attacker input.

## Patterns to grep (a map of where rules live, not a sink list)
- Money paths: `price|amount|total|subtotal|discount|coupon|promo|voucher|credit|balance|refund|currency|tax|fee`.
- Client-supplied totals: `req.body.total`, `request.json["price"]`, `params[:amount]`, `$_POST['price']`,
  `@RequestBody` DTOs with `price`/`total` fields that the server then charges or stores.
- State fields: `status|state|step|stage|phase|approved|verified|paid|locked`, assignments such as
  `order.status = body.status`, and enum transitions with no `if current == expected` guard.
- Validation: `min=`, `max=`, `gt=0`, `@Min`, `@Positive`, `validate_positive`: note where they are **absent**
  on quantity, amount and count fields, and whether they cover update, bulk and import paths.
- Limits: `limit|quota|max_|per_user|per_account|trial|seats|usage` and whether the counter lives server-side
  and is keyed by account.
- Feature flags and plans: `is_pro|plan ==|has_feature|entitlement|feature_enabled` and the handlers that
  never call them.
- Stripe-style or payment webhooks: whether the server recomputes amount and currency from its own records
  instead of trusting the callback or redirect parameters, and verifies payment status before fulfilment.

## PoC templates
- Price tamper: intercept `POST /api/checkout` and change `"price": 100` to `1`, or `"qty": -1`; confirm the
  charged amount or ledger entry. Static form: cite the handler that persists the client value.
- Negative amount: `POST /api/transfer {"to": B, "amount": -50}` and show the sign flip in the ledger code.
- Coupon: apply the same code twice, from two carts, or after removing the qualifying item.
- Step skip: as a new account, call `POST /orders/{id}/ship` or `/activate` directly, with no payment event.
- Limit: create the resource through the import or bulk endpoint and show the quota check is absent there.
- Refund: request a refund greater than the paid amount, or twice, and show the missing comparison.
- Plan gate: call the premium API endpoint with a free-plan token and show no entitlement check on the server.
- Many findings are `needs-runtime`; a clear code path plus the broken invariant is acceptable evidence.

## Variant hunting
- When one tampered field is trusted, grep for every other client-supplied number and flag in the same DTO.
- Same helper, other callers: `apply_coupon`, `calculate_total`, `charge`, `grant_credit`, `check_quota`.
- Same rule across channels: web, mobile, GraphQL, REST v1 and v2, admin tools, partner API, batch jobs.
- Reverse and cleanup operations: cancel, refund, downgrade, delete, restore, merge, transfer.
- Time-based rules: expiry, trial end, billing cycle, timezone and daylight-saving edge cases.

## False-positive filters
- The server recomputes the value from its own catalogue or database and ignores the client field.
- A state-transition guard (`WHERE status = 'pending'` in the update, a state-machine library, a DB constraint
  or check) enforces the order on every path that reaches the step.
- The quota or limit is enforced in a shared service layer used by every entry point, scoped per account.
- The flaw requires an admin or an already trusted partner, and no privilege is gained beyond their role.
- A negative or odd value is rejected by a validator you verified covers the actual route (not only the form).
- Impact is nil: no money, no entitlement, no data. Cosmetic rule violations are informational.

## CWE / OWASP
CWE-840 (business logic errors), CWE-841 (improper enforcement of behavioral workflow), CWE-602 (client-side
enforcement of server-side security), CWE-472 (external control of assumed-immutable web parameter), CWE-799
(improper control of interaction frequency), CWE-190 (integer overflow), CWE-639 for object-level cases. OWASP
A04:2021 Insecure Design; OWASP API Security Top 10 2023 "Unrestricted Access to Sensitive Business Flows".
Severity: use the table in "Severity for this class" above.

## Chaining hints
Logic flaw + `race-conditions` (parallel redemption) multiplies loss; mass assignment from `access-control`
sets `plan` or `balance`; step skip -> `auth` (unverified accounts); refund loop -> cash-out; price oracle
-> enumeration for later abuse; weak limits -> brute force or scraping.

## Detection signals (for defenders)
- **Business event logs** (order, payment, refund, coupon, credit, plan-change events with actor and amounts):
  totals that differ from the sum of lines or from the catalogue price; negative or zero-value charges;
  orders fulfilled with no paid event; one-time codes redeemed by many accounts; refunds above the paid amount.
- **Ledger and reconciliation**: balances created without matching external payments, accounts whose credits
  exceed inflows, stock or seat counts below plan, payouts above recorded sales.
- **API and gateway logs**: out-of-order calls (a later workflow route with no earlier route in the session),
  repeated hits to bulk or import endpoints that bypass quotas, one device or card across many fresh accounts.
- **Behavior-based ideas**: (1) alert when charged amount differs from server-side price for the same cart;
  (2) alert when an account reaches state N without events for states before N.
- ATT&CK: no precise technique id for business-logic abuse; omit one.

## Mitigation
Compute prices, totals, currency and entitlements on the server from trusted data; never accept them from the
client. Validate ranges (positive, bounded, integer minor units) on every path. Enforce state transitions in
one place with the current state checked in the write. Scope limits per account, enforce them in the shared
service layer and on bulk, import and API routes. Make money operations atomic and idempotent. Re-verify
payments server-side before fulfilment. Add tests that encode each invariant, including the abuse cases.
