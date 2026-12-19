# KB update run summary

## Changes
- `sh-kb-csrf/SKILL.md`: added false-positive filters (naive double-submit weakness, loose Origin matching and `Origin: null`, client-side CSRF) and mitigation guidance (Fetch Metadata policy, signed session-bound tokens, reject `text/plain` on JSON APIs, re-auth for high-impact actions).
- `sh-kb-open-redirect/SKILL.md`: added validator-bypass filters (parsed-component comparison, userinfo, post-validation transformation, parser mismatch, code continuing after redirect) and mitigation (id-to-target mapping, forward authorization).

## Sources consulted
- https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html

## Skipped content
- No prompt-injection or low-quality content encountered.
- Only two classes were touched; other classes were not reviewed this run.
