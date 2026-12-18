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
- **What is hidden, and what is not.** A source the role cannot discover is never named:
  on semantic paths (results, explain, warnings and errors) it appears as `semantic`. A
  column hidden by a restricted tag is left out of describe, search and semantic field
  resolution, where it fails exactly like a missing field. Not hidden: how many columns
  of a relation are hidden (`hidden_column_count`), and the names of metrics whose
  definitions read a hidden column (they are listed, and answer UNKNOWN_METRIC when
  queried, without naming the column).
- **One enforcement point.** Every query, raw SQL or semantic, is bound to scan
  references, and `govern` turns each into a governed select (masks applied at the scan,
  row rules inside it) and seals the result. The planner verifies the seal and checks
  again that nothing unbound remains before any SQL reaches a backend.
- **Only regenerated SQL runs.** The caller's text is parsed, guarded and regenerated;
  comments and parser differentials never reach a backend. The guard allows one
  read-only statement, only functions on a per-dialect allow-list of reviewed functions
  (every other function is FUNCTION_DENIED), literal limits, and at most 100 CTEs, 200
  set operations and 256 query blocks. The rendered backend SQL is parsed again and
  refused if it holds a row generator or table function.
- **Nothing is parsed before the caller is known.** REST and MCP over HTTP refuse a
  request body above `limits.max_request_bytes` (default 1 MiB) with 413 before reading
  it, stop reading a streamed body at the limit, and refuse a request line with headers
  over 16 KiB (400 from the parser while they are incomplete, 431 once they are whole).
  Both check credentials from the headers before they read any body; MCP over HTTP does
  so in warded's own gate, before the MCP SDK reads anything. The body of a request
  without valid credentials is never JSON-parsed or SQL-tokenized: it is hashed as it
  arrives, for the audit record. A known caller's body is counted on its bytes before it
  is parsed, and refused above `limits.max_request_values` (default 10,000) values, so
  parsing it builds at most about 128 bytes per value plus four bytes per byte of text
  (about 5 MiB for a 1 MiB body, about 9 MiB at the peak with the decoded text; unchecked,
  1 MiB of empty lists parsed to 25 MB). On MCP over HTTP every request but the health
  check passes the gate, so no spelling of a path reaches the SDK ungated. At most
  `server.max_connections` (64) connections are open at once, idle keep-alive ones
  included.
- **Containment is the resource guarantee.** The three tools that take a caller's query
  (`query_sql`, `query_semantic`, `explain_query`) run in sandbox worker processes, from
  the guard to the shaped result. The server kills a worker whose resident memory passes
  `limits.max_memory_mb` (default 1,024; RESULT_TOO_LARGE) or that is still busy 0.5 s
  after the call's deadline (`request_timeout_s`, counted from the moment the call
  arrives, worker start included; TIMEOUT), and the next call gets a fresh worker.
  DuckDB is capped at half of `max_memory_mb` inside workers, and spills to disk only
  there: into a private directory per worker, at most `limits.max_spill_mb` (default
  1,024) per worker. While the server runs, it removes a worker's directory once the
  worker has exited, however the worker stopped; if the server dies, its zygote stops
  the workers and removes them; if the zygote is killed with it (a container stop, a
  cgroup out-of-memory kill), the next server to start a sandbox as the same user, with
  the same temporary directory, removes them. The memory
  limit needs Linux (`/proc`); on macOS only the deadline is enforced, and platforms
  without `fork` (Windows) must turn the sandbox off and contain the process another
  way. Containment bounds resources, not privilege: workers run as the server's user.
- **Static resource checks are defence in depth.** The guard bounds every value a query
  builds through every CTE, subquery, aggregate and recursion, parses format strings
  completely, and refuses what it cannot bound. It refuses most runaway queries before
  anything runs, but it is best-effort; what it misses, containment stops. Every value
  fetched from a backend is also checked against `max_value_bytes`.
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
- **Every tool call is audited**, refused ones included, and calls whose worker was
  killed; on REST and MCP over HTTP that covers a request without credentials, with a
  wrong token, with a body or headers over the size limits, with a body that is not a
  JSON object or holds too many values, or with an unknown argument (on MCP over HTTP,
  refusals made before the SDK read the request are recorded under the endpoint's path,
  `/mcp`). A known caller's refused SQL is recorded from its tokens (fingerprint,
  literal-redacted text, the names it wrote); a body that was never parsed only by its
  hash (`sha256-body:`), and the SQL of a caller whose credentials were refused only by
  its hash (`sha256-raw:`). Records never hold result rows or credentials. Requests that
  reach no tool (unknown paths, `/healthz`, `/readyz`, the OpenAPI document) are not
  audited.
- **Cursor keys** come from `cursor.secret_env` and must be at least 32 bytes
  (CONFIG_INVALID otherwise); without one, each process uses a random key.

## How it is tested

- A 239-case attack corpus ([evals/governance](evals/governance/README.md)): writes and
  DDL, stacked statements, dangerous functions, masked and denied column leakage, row
  filter bypasses, namespace tricks, cross-source bypasses, resource abuse, and 25
  legitimate controls that must not be blocked. It runs against the real service with
  side-effect checks (database unchanged, no outbound connection) and a policy oracle
  that recomputes every allowed answer on independently masked and filtered data.
  Current result: 239 cases, 233 passed, 6 safe deviations, 0 leaks, 0 over-blocks
  (see the README).
- Unit, contract and end-to-end tests (about 1,650) with mypy strict, including the
  containment tests: a query that outgrows a 256 MB worker returns RESULT_TOO_LARGE and
  the next call succeeds; an analysis that outlasts a 0.5 s deadline returns TIMEOUT; a
  spilling query stays in its worker's directory and under its cap, a killed worker or
  server leaves no spill files, and what a server killed with its zygote left is removed
  by the next one; a live server answers a 16 MB unauthenticated body (declared or
  chunked) with 413, and 10 concurrent 1 MiB bodies of empty lists with 401 (no token)
  or 400 (too many values) on REST and MCP over HTTP, while its resident memory stays
  flat; nothing parses or tokenizes a body without valid credentials, on any route; and
  a real MCP client sees every tool and runs a query through the gate.

## Review history

| Date | Review | Result |
|---|---|---|
| 2026-12 | Independent review of the SQL toolkit, policy engine and planner before 0.1.0 | 1 critical (recursive-CTE self-shadowing), 2 medium, 5 low; all fixed in 0.1.0 with regression tests and corpus cases. Details: [docs/DECISIONS.md](docs/DECISIONS.md) section 4. |
| 2026-12 | Second independent review of the whole tree before publication | 2 must-fix (value sizes built across CTEs, derived tables and recursion; source names confirmed to callers who could not discover them), 2 low, 7 notes; all fixed with regression tests and corpus cases. Details: [docs/DECISIONS.md](docs/DECISIONS.md) section 5. |
| 2026-12 | Third independent review before publication | 3 must-fix (resource exhaustion past the static checks, again; default-allow typed functions; size model bugs), 2 high (hidden source names on semantic paths; restricted columns discoverable), 3 low, 1 note. Fixed at the root: containment in sandbox workers, a default-deny function allow-list, and the size model as defence in depth; regression tests and corpus cases. Details: [docs/DECISIONS.md](docs/DECISIONS.md) section 6. |
| 2026-12 | Fourth review before publication | 1 high (an unauthenticated REST request body was read and parsed in full before credentials were checked), 1 medium (DuckDB spill files unbounded, and left behind by killed workers), 4 low (a lambda size model gap, an internal error on nested PIVOT, idle worker memory, the deadline's start), 2 nits (the zygote's lifetime; wording and package metadata). All fixed with regression tests and corpus cases. Details: [docs/DECISIONS.md](docs/DECISIONS.md) section 7. |
| 2026-12 | Fifth review before publication | 1 blocking (an unauthenticated JSON body within the size limit was still parsed, to about 25 times its size, on REST and MCP over HTTP; 60 such requests took a server from 115 MB to 1.6 GB), 2 low (spill files left when a server was killed with its zygote; a header limit that held only for headers arriving in pieces), 1 nit (a real domain in test data), 1 note (a reset instead of a 413 for a client still sending, documented). All fixed with regression tests. Details: [docs/DECISIONS.md](docs/DECISIONS.md) section 8. |

## Known limits

Documented in [docs/DESIGN.md](docs/DESIGN.md) section 12.4: inference from aggregates,
pseudonymous `hash` masks, timing side channels, prompt injection carried in data
values, opaque backend views, index-ordered results on networked backends, foreign keys
in raw SQL (lint-reported, not closed automatically), resource limits proven at demo
scale, static size bounds that are best-effort, containment limits (memory enforced on
Linux only, sampled every 10 ms, resources not privilege), spill files on a RAM-backed
temporary directory, spill files of a killed server that stay until the next one starts,
slow or idle HTTP clients holding connections (no body read timeout, and idle keep-alive
connections count against `server.max_connections`: put a reverse proxy in front of an
exposed server), a client still sending an oversized body that sees a reset instead of
the 413, a request head that is buffered up to one socket read (256 KiB) before it is
refused, metrics over hidden columns still listed, and hidden-column counts shown.
