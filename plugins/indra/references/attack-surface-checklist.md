# Attack-surface enumeration checklist (recon)

sh-recon uses this to populate `entry_points`, `trust_boundaries`, and `dangerous_sinks` in
`codebase-map.json`. The goal is to hand hunters a precise list of where untrusted input enters and
where dangerous operations happen, so they trace source->sink instead of scanning blind.

## 1. Input entry points (sources)
Search for each kind below, and say in `recon.md` which kinds you searched for and found none of.
- **HTTP routes / controllers**: every route decorator/registration. Record method, path, handler, and
  whether auth middleware guards it (`auth_required`, see section 2). Frameworks: Express/Koa,
  Flask/FastAPI/Django, Spring `@RequestMapping`, Rails routes, Gin/Echo, Laravel routes, ASP.NET
  controllers. Include routes mounted by plugins and libraries (admin panels, auth providers, API
  doc and health endpoints) and catch-all or wildcard routes.
- **Admin, debug and internal routes**: `/admin`, `/debug`, `/internal`, `/actuator`, `/metrics`,
  `__debug__`, profilers, GraphiQL/playground, Swagger UI, routes enabled only by an env flag.
- **Webhooks and callbacks**: payment, SCM, chat and OAuth/SSO callbacks. Note whether the signature
  or state is verified, and where.
- **GraphQL**: every resolver and mutation (not just the `/graphql` route), field-level auth,
  introspection setting, batching and depth limits.
- **gRPC / Thrift / RPC**: service definitions (`.proto`) and their server implementations, plus
  interceptors.
- **WebSockets and SSE**: connection handlers and per-message handlers; auth at connect vs per message.
- **Server actions and RPC-style framework endpoints**: Next.js server actions and route handlers,
  Remix actions/loaders, tRPC procedures, Rails/Django/Laravel form actions, JSON-RPC dispatch. These
  are public HTTP endpoints even when they look like function calls.
- **Message consumers and background jobs**: queue/topic/stream consumers, Celery/Sidekiq/Bull tasks,
  cron and scheduled jobs. Record who can enqueue (a public route, another service, an operator).
- **File and archive importers**: uploads, CSV/Excel/XML/JSON importers, zip/tar extraction, image and
  document processors, import-from-URL.
- **Deserialized inputs**: cookies, signed or encrypted tokens, cache entries, message bodies and files
  read back with `pickle`, Java serialization, `yaml.load`, `unserialize`, `BinaryFormatter`.
- **CLI args, env vars, config files** read at runtime.
- **Inter-service calls** that forward client-controlled data.
- **CI/CD and IaC in the repo**: workflows (especially `pull_request_target`, `workflow_run`, issue and
  comment triggers that run on forked or external input), build scripts, Dockerfiles, Kubernetes,
  Terraform/CloudFormation. Record these in `recon.md` and as a build -> runtime trust boundary.

For `codebase-map.json`, use the `kind` values in state-files.md; for anything else choose the closest
(`http-route` for anything served over HTTP, `queue` for broker-fed consumers) and name the transport in
`handler`.

## 2. Auth per entry point (derive it, do not guess it)
- Find where middleware, filters, interceptors, guards and decorators are registered: global, router or
  group, route. Write down the order they run in: a guard mounted after the routes it should cover,
  or on one route group only, does not protect what it seems to.
- Find the exemptions: `skip_before_action`, `permitAll()`, `@csrf_exempt`, `[AllowAnonymous]`,
  `@PermitAll`, public-path allowlists, route-order shadowing (a public route that matches first).
- `auth_required: true` only when an authentication check runs before the handler on that route. When
  you cannot tell, set `false` and mark it unverified in `recon.md`.
- In `recon.md`, give each entry point its chain (`file:line` per step) and the role or permission it
  needs, so hunters can compare it with its siblings.

## 3. Trust boundaries
- Unauthenticated vs authenticated surface; user vs admin; tenant A vs tenant B (multi-tenancy).
- Client-supplied identifiers used for lookups (IDOR risk).
- Server-to-internal-service and server-to-cloud-metadata paths (SSRF risk).
- Third-party input coming back in: webhook bodies, OAuth/SSO responses, partner API responses.
- Data written by a lower-privileged party and read in a higher-privileged context (admin views,
  jobs, exports): the second-order boundary.
- Build -> runtime: CI workflows triggered by external input, and the secrets they can reach.
- Anywhere data crosses from "attacker-influenced" to "trusted" without validation.

## 4. Dangerous sinks (per class - hand these to the matching hunter)
- **sqli**: raw query builders, string-formatted SQL, ORM `.raw()`/`.extra()`.
- **injection**: `exec`/`system`/`spawn`/`eval`, template `render_string`, LDAP filters, NoSQL `$where`.
- **path-traversal / file-upload**: `open`/`readFile`/`sendFile`/`os.path.join` with user paths; upload handlers.
- **ssrf**: outbound HTTP clients (`requests`, `fetch`, `http.get`, `urllib`) with user URLs.
- **xss**: template output without escaping, `innerHTML`, `dangerouslySetInnerHTML`, `v-html`.
- **deserialization**: `pickle`, `yaml.load`, `Marshal`, `ObjectInputStream`, `unserialize`.
- **xxe**: XML parsers with external entities enabled.
- **crypto**: `md5`/`sha1` for passwords, `Math.random` for tokens, hardcoded IV/keys, ECB mode.
- **auth/access-control**: session/JWT verification, permission checks, ownership checks.
- **secrets**: hardcoded keys/passwords/tokens in source and config.
- **prompt-injection**: model SDK calls (`messages.create`, `chat.completions.create`, `generate_content`), prompt
  templates built from user or fetched text, tool definitions and handlers, agent frameworks, MCP tool handlers,
  model output rendered as HTML or Markdown or passed to a shell, SQL, `eval` or template, shared vector stores.
- **business-logic**: no sink; money, quota, coupon, refund and state-transition handlers that trust client
  totals, flags or step order.
- **ci-cd**: `pull_request_target`/`workflow_run` with checkout of PR code, `${{ github.event.* }}` in `run:`,
  unpinned actions and images, broad `permissions`, `curl | sh`, unlocked installs, self-hosted runners.
- **misconfig**: CORS origin reflection with credentials, debug flags, missing cookie flags and headers, exposed
  actuator or admin routes, public buckets, `0.0.0.0/0`, wildcard IAM, privileged pods, root containers.

## 5. Framework defaults and security configuration
- Auto-escaping templates (Jinja2/React/Rails) - reduces XSS risk except in raw sinks.
- ORM parameterization defaults - reduces SQLi except in raw APIs.
- Built-in CSRF protection (Django, Rails, Spring Security) - note if disabled or exempted.
- Where security configuration lives, each with `file:line`: framework security settings, CORS, cookie
  and session flags, security headers, debug and error-detail flags, parser options (XML entities, YAML
  loader, upload and body limits), secret loading, and per-environment overrides (a safe default
  undone in `production` config, or the reverse).

Record these in `recon.md` so hunters calibrate false positives and treat configuration as part of
the path.
