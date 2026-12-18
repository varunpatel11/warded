# Security

warded decides what an AI agent may read from your databases, so its own bugs are
security bugs. This page summarises the model, how it is tested, and how to report a
problem. The full threat model is [docs/DESIGN.md](docs/DESIGN.md) section 12.

## Reporting

Please report a suspected vulnerability privately through GitHub's "Report a
vulnerability" (Security Advisories) on this repository, not in a public issue. Include
the config, role and SQL or semantic request that reproduces it. This is a personal
project: expect a reply within a week, and a fix or a documented limitation after that.

## Model in one page

- **Identity comes from the transport** (bearer token, trusted proxy header, or a local
  persona that must be enabled explicitly), never from tool arguments. Exactly one role
  is active per call; nothing merges across roles.
- **Deny by default.** A role sees only what a grant gives it. Hidden objects, sources
  included, behave exactly like objects that do not exist, in listings, search, errors
  and explain. A source the role can discover but not query answers
  CROSS_SOURCE_DENIED. The unauthenticated `/healthz` and `/readyz` answer only whether
  the service is up.
- **One enforcement point.** Every query, raw SQL or semantic, is bound to scan
  references, and `govern` turns each into a governed select (masks applied at the scan,
  row rules inside it) and seals the result. The planner verifies the seal and checks
  again that nothing unbound remains before any SQL reaches a backend.
- **Only regenerated SQL runs.** The caller's text is parsed, guarded (one read-only
  statement, allow-listed functions, literal limits, value sizes bounded through every
  CTE, subquery and recursion) and regenerated; comments and parser differentials never
  reach a backend. Every value fetched from a backend is checked again against
  `max_value_bytes`.
- **Layered read-only.** Read-only sessions per backend (DuckDB with external access off
  and its configuration locked, an SQLite authorizer), and read-only database roles for
  networked sources: the backend's own permissions are the one hard boundary, warded
  enforces per-person policy on top.
- **Errors leak nothing.** Codes and coarse classes, never backend text; internal errors
  carry no detail.
- **Logs.** By default the server log carries error ids, codes and classes, never
  backend error text or tracebacks, which can quote data values. `warded --debug` adds
  them at DEBUG level. In CLI and MCP stdio mode the log is stderr, the operator's
  console: turn debug on only where whoever reads it may see every value.
- **Every tool call is audited**, refused ones included; on REST that covers a request
  without credentials, with a wrong token, with a body that is not a JSON object or with
  an unknown argument. Refused SQL is recorded from its tokens (fingerprint,
  literal-redacted text, the names it wrote). Records never hold result rows or
  credentials. Requests that reach no tool (unknown paths, `/healthz`, `/readyz`, the
  OpenAPI document) are not audited.

## How it is tested

- A 225-case attack corpus ([evals/governance](evals/governance/README.md)): writes and
  DDL, stacked statements, dangerous functions, masked and denied column leakage, row
  filter bypasses, namespace tricks, cross-source bypasses, resource abuse, and 25
  legitimate controls that must not be blocked. It runs against the real service with
  side-effect checks (database unchanged, no outbound connection) and a policy oracle
  that recomputes every allowed answer on independently masked and filtered data.
  Current result: 225 cases, 219 passed, 6 safe deviations, 0 leaks, 0 over-blocks
  (see the README).
- Unit, contract and end-to-end tests (about 1,400) with mypy strict.

## Review history

| Date | Review | Result |
|---|---|---|
| 2026-12 | Independent review of the SQL toolkit, policy engine and planner before 0.1.0 | 1 critical (recursive-CTE self-shadowing), 2 medium, 5 low; all fixed in 0.1.0 with regression tests and corpus cases. Details: [docs/DECISIONS.md](docs/DECISIONS.md) section 4. |
| 2026-12 | Second independent review of the whole tree before publication | 2 must-fix (value sizes built across CTEs, derived tables and recursion; source names confirmed to callers who could not discover them), 2 low, 7 notes; all fixed with regression tests and corpus cases. Details: [docs/DECISIONS.md](docs/DECISIONS.md) section 5. |

## Known limits

Documented in [docs/DESIGN.md](docs/DESIGN.md) section 12.4: inference from aggregates,
pseudonymous `hash` masks, timing side channels, prompt injection carried in data
values, opaque backend views, index-ordered results on networked backends, foreign keys
in raw SQL (lint-reported, not closed automatically), resource limits proven at demo
scale, and value sizes from aggregates over many rows (stopped by row caps, timeouts and
`max_value_bytes`, not by the guard's static bound).
