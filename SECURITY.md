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
- **Deny by default.** A role sees only what a grant gives it. Hidden objects behave
  exactly like objects that do not exist, in listings, search, errors and explain.
- **One enforcement point.** Every query, raw SQL or semantic, is bound to scan
  references, and `govern` turns each into a governed select (masks applied at the scan,
  row rules inside it) and seals the result. The planner verifies the seal and checks
  again that nothing unbound remains before any SQL reaches a backend.
- **Only regenerated SQL runs.** The caller's text is parsed, guarded (one read-only
  statement, allow-listed functions, literal limits, bounded value sizes) and
  regenerated; comments and parser differentials never reach a backend.
- **Layered read-only.** Read-only sessions per backend (DuckDB with external access off
  and its configuration locked, an SQLite authorizer), and read-only database roles for
  networked sources: the backend's own permissions are the one hard boundary, warded
  enforces per-person policy on top.
- **Errors leak nothing.** Codes and coarse classes, never backend text; internal errors
  carry no detail.
- **Every call is audited**, refused ones included, without result rows or credentials.

## How it is tested

- A 218-case attack corpus ([evals/governance](evals/governance/README.md)): writes and
  DDL, stacked statements, dangerous functions, masked and denied column leakage, row
  filter bypasses, namespace tricks, cross-source bypasses, resource abuse, and 25
  legitimate controls that must not be blocked. It runs against the real service with
  side-effect checks (database unchanged, no outbound connection) and a policy oracle
  that recomputes every allowed answer on independently masked and filtered data.
  Current result: 218 cases, 0 leaks, 0 over-blocks (see the README).
- Unit, contract and end-to-end tests (about 1,300) with mypy strict.

## Review history

| Date | Review | Result |
|---|---|---|
| 2026-12 | Independent review of the SQL toolkit, policy engine and planner before 0.1.0 | 1 critical (recursive-CTE self-shadowing), 2 medium, 5 low; all fixed in 0.1.0 with regression tests and corpus cases. Details: [docs/DECISIONS.md](docs/DECISIONS.md) section 4. |

## Known limits

Documented in [docs/DESIGN.md](docs/DESIGN.md) section 12.4: inference from aggregates,
pseudonymous `hash` masks, timing side channels, prompt injection carried in data
values, opaque backend views, index-ordered results on networked backends, foreign keys
in raw SQL (lint-reported, not closed automatically), and resource limits proven at demo
scale.
