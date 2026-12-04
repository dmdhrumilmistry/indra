# Last knowledge-base auto-update - summary

Run date: 2026-12-04

## Classes changed

- **`sh-kb-csrf`** (`SKILL.md`): added SameSite caveats (site vs origin scope, sibling/taken-over subdomains,
  browser default differences, client-side CSRF), the cookie-only double-submit token flaw, login CSRF
  mitigation (pre-session token, session regeneration), and mitigation guidance (Fetch Metadata
  `Sec-Fetch-Site` with Origin/Referer fallback, HMAC-signed double-submit, `__Host-` prefix, constant-time
  compare, no tokens in URLs).
- **`sh-kb-open-redirect`** (`SKILL.md`): added a section on server-side forwards as access-control sinks and
  the PHP missing-`exit` after `Location` pitfall; mitigation now says to redirect to the exact validated string,
  use a browser-compatible parser, reject userinfo, and map opaque ids to URLs.

## Sources consulted

- https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html

## Prompt-injection or low-quality content

None encountered.
