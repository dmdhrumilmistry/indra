# KB update run summary

## Changes
- `sh-kb-csrf/SKILL.md`: added weak token/origin check pitfalls (naive double-submit, missing/prefix/null Origin,
  forwarded-host trust), Fetch Metadata fallback caveat, login CSRF; mitigation now recommends signed double-submit
  (HMAC, `__Host-` prefix) and Fetch Metadata as a layer.
- `sh-kb-open-redirect/SKILL.md`: added PHP Location-without-exit and user-controlled server-side forward sinks,
  a parsed-component allowlist false-positive filter (userinfo, exact URL), and mitigation of id-to-destination mapping.

## Sources consulted
- https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html

## Prompt injection / low-quality content
- None encountered.
