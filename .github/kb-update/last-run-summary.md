# Last knowledge-base auto-update - summary

Run date: 2027-01-01

## Classes changed

- **`sh-kb-csrf`** (`SKILL.md`): added false-positive-filter notes on naive vs signed double-submit cookies
  (sibling-subdomain cookie writes, `__Host-` prefix), whole-origin `Origin`/`Referer` matching and the `null`
  origin, Fetch Metadata (`Sec-Fetch-Site`) needing a fallback, and client-side CSRF (same-origin JS building
  requests from fragment/`window.name`/`postMessage`). Mitigation line now mentions rejecting simple content types
  and signed double-submit.
- **`sh-kb-open-redirect`** (`SKILL.md`): added a filter that validation must use parsed scheme/host/port and the
  same value that is redirected, and a PHP note that code after `header("Location")` runs without `exit`.

## Sources consulted

- https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html

## Skipped content

No prompt-injection or low-quality content encountered.
