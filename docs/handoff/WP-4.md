# WP-4 handoff: policy engine

Branch `wp-4`. Owner files only: `src/warded/policy/**`, `tests/policy/**`, this note.

## Built

| Module | Public functions |
|---|---|
| `policy/grants.py` | `most_specific_grant`, `decide`, plus `discoverable`, `covers`, `overlaps`, `allows`, `column_allowed`, `grant_parts` |
| `policy/rules.py` | `compile_rule`, `explain_rule`, plus `rule_columns` (linter) and `MAX_VIA_DEPTH` |
| `policy/masks.py` | `mask_expression`, plus `masked_type`, `parse_mask_sql` |
| `policy/patterns.py` (new) | pattern matching, effective tags, row-security stance, `SCAN_ALIAS`, identifier and backend-table helpers |
| `policy/engine.py` | `PolicyEngineImpl` (every `PolicyEngine` method), `build_policy_engine` |
| `policy/explain.py` | `explain_grants`, `audit_grants` |
| `policy/lint.py` | `lint_policies` |

Nothing is left as `NotImplementedError`.

## Tests

- Acceptance: `tests/policy/test_policy.py`, pending marker removed, 9/9 pass.
- New: `tests/policy/test_policy_engine.py` (27 unit tests) and
  `tests/policy/test_corpus_oracle.py` (68 corpus cases inline, plus every `mask`, `deny`
  and `rf` case of the corpus file when it is present).
- Full suite: `174 passed, 25 skipped, 86 xfailed`.
  With `WARDED_ATTACK_CORPUS=~/personal/_staging/attacks/attacks.yaml`: `tests/policy`
  gives `172 passed` (all 68 corpus file cases match the policy oracle).
- Gates green: `ruff check`, `ruff format --check`, `mypy` (strict), `pytest -q`.

The corpus test runs every case end to end: guard, bind, `govern`, `inline_scans`, SQL
in the source dialect, executed on in-memory SQLite/DuckDB copies of the demo schema,
then compared (as multisets, error for error) with the oracle: masks in place,
non-EMEA campaigns and their children deleted, `products.unit_cost` dropped. Blocked
cases must land in COLUMN_DENIED. rf-014 (PIVOT root) and rf-015 (SUMMARIZE) are
guard-level (WP-2) and are not run here.

`tests/policy/conftest.py` shims WP-2's `guard_sql`, `bind_sql`, `qualify_columns`,
`column_lineage` and `hash_text` **only while the real function raises
NotImplementedError**, so after the merge the same tests run against WP-2's code. The
shim binder handles pinned calls only.

## Behaviour

- **Admission** (grants): the most specific covering grant decides; `*` covers the root;
  `query` implies `discover`; ancestors of discoverable nodes are discoverable; deny by
  default. Grant paths match exactly (case-sensitive). Two grants with the same path
  resolve to the one with fewer privileges. `can` returns False when `ctx.role` is not
  one of the principal's roles or is undefined.
- **Source gate**: `can_query_source` is true only if some physical relation of the source
  is queryable under the role; `semantic` is never a SQL source.
- **Scan policy**: columns with a restricted tag not unhidden by the relation's grant are
  hidden; on the SQL path the grant's `columns` rules deny columns; the first matching
  mask (column pattern or tag) wins; matching row filters are AND-ed; `required` with no
  matching filter raises ROW_POLICY_MISSING. Tags and stances from the catalog are
  combined with `column_tags` and `relation_security` from policies.yaml (union, the
  stricter stance wins), so a catalog that forgot them cannot lose governance.
  Data-policy patterns match case-insensitively (a wider match only adds governance).
- **Row rules** compile to canonical (DuckDB) predicates over raw columns qualified with
  the scan alias `__warded_t`; values are SQLGlot literals. `via` becomes
  `col IN (SELECT parent_col FROM <parent> AS __warded_t WHERE <parent's own rules>)`,
  same source only, depth <= 4, cycles fail closed (CONFIG_INVALID).
- **Governed select**: `SELECT <col | mask(col) AS col, ...> FROM <backend> AS __warded_t
  [WHERE <predicate>]`. Identifiers are quoted unless lowercase and not a keyword. A
  relation whose columns are all denied or hidden projects `NULL AS __warded_none`.
- **govern** order: role check, structure check, admission, scan policies, join-column
  check, qualification (WP-2), scan-column check, governed selects, lineage, seal.
  Defence in depth, independent of WP-2:
  - every table in the bound AST must be a scan reference with a `ScanRef`, a CTE name or
    a table function, else INTERNAL_ERROR (e.g. `FROM '/etc/passwd'` left by a binder);
  - SQL mode admits every scan even if the binder did not request it, re-checks the
    pinned source and the source gate (CROSS_SOURCE_DENIED);
  - semantic mode requires at least one requested METRIC and only semantic requested
    objects (INTERNAL_ERROR otherwise);
  - NATURAL JOIN or USING on a denied column name is COLUMN_DENIED (deny-011/012);
  - after qualification, every column read from a scan, in any scope (including the
    unqualified HAVING columns SQLGlot leaves out of `Scope.columns`), must be visible,
    else COLUMN_DENIED / UNKNOWN_COLUMN. A test replaces the qualifier with a no-op and
    the denied-column reads are still refused.
- **explain_grants**: verdicts as in the contract. A name the caller cannot discover gets
  a neutral `denied` whether or not it exists. `roles_that_allow` and `not_configured`
  only for callers with `audit` or `explain_any`. Explaining another principal needs
  `explain_any` on the root or on the object; the target is built from policies.yaml
  bindings and evaluated in its default role (or `role` when the target holds it). Row
  rules of relations the caller cannot discover are listed by name and result only.
  Semantic objects map to their physical relations through the registry.
- **audit_grants** (needs `audit` on the path): one entry per role and overlapping grant,
  with principals, excluded columns, masked columns of the relations that grant decides
  (semantic grants: the relations behind their datasets), row rules and the six flags;
  lint findings mentioning the path are appended.
- **lint**: the documented codes, plus four new ones (below). `build_policy_engine` raises
  CONFIG_INVALID on any error (details list every error) and logs warnings and infos.
  The demo has no errors.

## Deviations

1. `compile_rule` gains an optional keyword `named` (top-level `row_rules`, needed for
   `use`); `explain_rule` gains optional `named` and `parent_scan`. Existing calls work.
2. New lint codes: POLICY_GRANT_COLUMN_UNKNOWN [error] (a grant `exclude`/`include` names a
   column no covered relation has: a dangling exclude is a silent exposure after a
   rename), POLICY_INVALID_RULE [error] (unparsable SQL, via column count mismatch,
   `use` cycle; [warning] for an empty `any_of`/`all_of`), POLICY_DUPLICATE_GRANT
   [warning], POLICY_ATTRIBUTE_UNBOUND [warning]. A mask tag on no column is
   POLICY_DANGLING_RULE at warning severity.
3. Empty `any_of: []` / `all_of: []` compile to FALSE (fail closed), not TRUE.
4. `partial` masks show `replacement + last N` only for values longer than N; shorter
   values become the bare replacement (the stub's `RIGHT(...)` would show them whole).
   It uses `SUBSTRING`/`LENGTH`, not `RIGHT` (SQLite has no `RIGHT`).
5. Refusals for explaining someone else without `explain_any` and for `audit_grants`
   without `audit` use RELATION_DENIED (no privilege-specific code exists).
6. POLICY_UNMASKED_TAG checks `pii` only and skips admin-like roles (a grant holding
   `audit`); `audit_grants` still flags them `unmasked_tagged_column`.
7. `via` keeps only child rows whose key matches a *visible* parent row, so orphan child
   rows (key matching no parent at all) are excluded too. The corpus oracle deletes only
   children of deleted parents; the two agree when the data has no orphans.

## Limits

- Restricted tags are unhidden only by the grant on the physical relation; a semantic
  grant cannot unhide them.
- `explain_grants` for metrics evaluates the metric's base datasets, not the datasets of
  dimensions; it needs a registry (none in the policy tests, so semantic explain is
  covered only for discover-only metrics).
- The demo admin's `*` grant covers everything, so `not_configured` never appears there.
- `can_query_source` walks the catalog's relations on every call (no cache).
- Mask `band` uses `FLOOR`; SQLite has it only with math functions compiled in (the WSL
  Python's SQLite 3.45.1 does). `hash` relies on WP-2's `hash_text`.
- The corpus tests compare results as multisets, not ordered lists.

## Contract change requests

1. `src/warded/errors.py`: add `PRIVILEGE_DENIED` (family AUTH, stage authorize, 403) for
   a missing `explain_any` / `audit` privilege. Now RELATION_DENIED. Affects WP-6 (HTTP
   mapping, audit) and WP-7 (nothing in the corpus depends on it).
2. `docs/DESIGN.md` 7.4 and 7.7: record deviations 2, 3, 4 and 7 (lint codes, empty
   combinators, partial masks, via and orphans). Affects WP-7 (oracle wording).
3. `tests/support/demo_catalog.py`: give `FakeCatalog` the semantic relations (datasets
   and metrics of the demo models) so policy and service tests can explain semantic
   objects without hand-built extras. Affects WP-3, WP-6 tests (additive).

## Risks for other packages

- **WP-2 (qualify)**: SQLGlot 30.41 `qualify` does not reject a NATURAL JOIN whose join
  column is missing from the schema, and `Scope.columns` omits unqualified HAVING
  columns. On SQLite an unresolved double-quoted identifier is a string literal, so
  `HAVING MAX("unit_cost") > 50` runs without error. `govern` covers all three, but
  WP-2 should still raise COLUMN_DENIED itself.
- **WP-2 (guard)**: governed selects alias the backend table `__warded_t`; the guard must
  keep refusing caller identifiers that start with `__warded`.
- **WP-3**: the compiler must request every metric (kind METRIC) and the datasets of
  dimensions and filters with their field names in `columns`; `govern` refuses a
  semantic query without a METRIC and any physical requested object.
- **WP-5**: `GovernedQuery.ast` is the qualified AST; scans are still scan references and
  each governed select is self-contained (inline it verbatim).
- **WP-6**: `explain_grants` with `principal` must be audited with `on_behalf_of`;
  `build_policy_engine` fails startup on lint errors.
