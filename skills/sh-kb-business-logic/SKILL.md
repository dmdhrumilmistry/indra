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

## Detection recipe
1. List rules and invariants (above). Keep a table: invariant, enforcement point, bypass idea.
2. For each money or entitlement endpoint, list the inputs and decide which ones the server derives itself and
   which it trusts. Trusted-but-client-supplied is a finding candidate.
3. Walk the state machine: draw the allowed transitions, then check whether each handler verifies the current
   state before acting. Look for handlers reachable from any state.
4. For each limit, find where the counter increments, what scopes it, and which other entry points (bulk,
   import, clone, API v1 or v2, admin, mobile) create the same resource without incrementing it.
5. Test numeric edges mentally: negative, zero, max int, tiny fractions, mixed currencies, repeated operations.
6. Check atomicity and idempotency of money moves; if a concurrency gap exists, hand it to `race-conditions`.
7. Compare siblings: the web checkout vs the mobile or API checkout, create vs update, v1 vs v2. One path
   usually carries the check, another does not.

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

## CWE / OWASP / severity
CWE-840 (business logic errors), CWE-841 (improper enforcement of behavioral workflow), CWE-602 (client-side
enforcement of server-side security), CWE-472 (external control of assumed-immutable web parameter), CWE-799
(improper control of interaction frequency), CWE-190 (integer overflow), CWE-639 for object-level cases. OWASP
A04:2021 Insecure Design; OWASP API Security Top 10 2023 "Unrestricted Access to Sensitive Business Flows".
Severity follows value at risk: free goods, credit minting or payout manipulation -> **high** or **critical**;
limit or trial bypass -> **medium**; minor discounts -> **low**.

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
