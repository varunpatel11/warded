"""``PolicyEngineImpl``: admission, scan policies and ``govern``. Owner: WP-4.

``govern(ctx, bound)`` is the one enforcement point (docs/DESIGN.md section 7.5):

1. Admission: every ``bound.requested`` object needs its privilege under the active
   role's most specific grant (RELATION_DENIED / UNKNOWN_* if not discoverable).
   Semantic datasets: the grant's ``columns`` rules apply to the named fields
   (COLUMN_DENIED). SQL mode: also re-check the source gate for every scan source
   (CROSS_SOURCE_DENIED), as defence in depth behind the binder.
2. Scan policies: ``scan_policy(ctx, relation, path=...)`` for every scan, where path is
   "sql" for SQL mode and "semantic" for semantic mode.
3. Qualify: ``warded.sql.qualify_columns`` against the governed schema built from each
   policy's ``visible_columns``; stars expand to visible columns only; explicit denied
   columns raise COLUMN_DENIED.
4. Rewrite: build each scan's governed select ``SELECT <col or mask(col) AS col, ...>
   FROM <backend_name> [WHERE <row predicate>]``. Masks wrap the raw column at the scan,
   so joins, filters, sorts, groups, windows and aggregates all see masked values.
   Policy predicates (row rules, ``via`` sub-selects) read raw columns internally.
5. Lineage: ``warded.sql.column_lineage`` gives each output column's inputs; an output
   is ``masked`` when any input column is masked in its scan policy.
6. Seal with ``warded.ir.seal_governed`` and return the ``GovernedQuery``.

Defence in depth inside ``govern`` (independent of the binder and of qualification):
every table in the bound AST must be a scan reference or a CTE name (else
INTERNAL_ERROR); every SQL-mode scan is admitted even if the binder forgot to request
it; NATURAL JOIN and USING on a denied column name are refused (COLUMN_DENIED); and
after qualification every column read from a scan is checked against the scan's
visible columns. The governed select itself only ever projects visible columns, so a
miss in any of these checks fails at the backend instead of leaking.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cache
from typing import Literal

import sqlglot
import sqlglot.errors
from sqlglot import exp
from sqlglot.errors import OptimizeError
from sqlglot.optimizer.scope import Scope, traverse_scope

from warded.config.loader import LoadedConfig
from warded.config.models import Grant, MaskRule, MaskSpec, RoleDef
from warded.context import CallContext, Principal
from warded.contracts import (
    AuditGrantsRequest,
    AuditGrantsResponse,
    ExplainGrantsRequest,
    GrantExplanation,
    LintFinding,
)
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Catalog, PolicyEngine, SemanticRegistry
from warded.ir import (
    SCAN_TABLE_PREFIX,
    BoundQuery,
    GovernedQuery,
    GovernedScan,
    MaskApplied,
    OutputColumn,
    RequestedObject,
    RowRuleApplied,
    ScanPolicy,
    iter_scan_refs,
    scan_table_name,
    seal_governed,
)
from warded.policy import explain as _explain
from warded.policy import lint as _lint
from warded.policy.grants import (
    column_allowed,
    decide,
    discoverable,
    most_specific_grant,
)
from warded.policy.keys import model_exclusions
from warded.policy.masks import mask_expression, masked_type
from warded.policy.patterns import (
    backend_table,
    column_matches,
    display_sql,
    effective_tags,
    ident,
    relation_matches,
    row_security,
    scan_column,
)
from warded.policy.rules import MAX_VIA_DEPTH, ParentScan, compile_rule
from warded.sql import lineage as _lineage
from warded.sql import qualify as _qualify
from warded.sql.scoping import is_reserved_cte, unbound_tables
from warded.types import (
    CANONICAL_DIALECT,
    SEMANTIC_SOURCE,
    Address,
    ColumnInfo,
    ColumnRef,
    DataType,
    NamespacePath,
    Privilege,
    QueryMode,
    Relation,
    RelationKind,
    RowSecurity,
)

__all__ = ["PolicyEngineImpl", "build_policy_engine"]

log = logging.getLogger("warded.policy")

ScanPath = Literal["sql", "semantic"]


@dataclass(frozen=True)
class _Columns:
    """Column part of a scan policy, plus the mask specs ``ScanPolicy`` does not carry."""

    visible: tuple[ColumnInfo, ...]
    denied: tuple[str, ...]
    hidden: int
    masks: Mapping[str, MaskApplied]
    specs: Mapping[str, MaskSpec]


def _fail_unknown(kind: RelationKind, address: Address) -> WardedError:
    if kind is RelationKind.METRIC:
        return WardedError(ErrorCode.UNKNOWN_METRIC, f"Unknown metric {address.relation!r}.")
    return WardedError(ErrorCode.UNKNOWN_RELATION, f"Unknown relation {address.relation!r}.")


class PolicyEngineImpl:
    """Implements ``warded.interfaces.PolicyEngine`` over ``policies.yaml``.

    Roles are evaluated one at a time: exactly one role is active per call, so no rule
    ever merges grants, masks or row rules across roles.
    """

    def __init__(self, config: LoadedConfig, catalog: Catalog, registry: SemanticRegistry) -> None:
        self._config = config
        self._policies = config.policies
        self._catalog = catalog
        self._registry: SemanticRegistry | None = registry
        self._restricted = frozenset(config.policies.defaults.restricted_tags)
        self._exclusions: dict[tuple[str, str, str], dict[str, frozenset[str]]] = {}

    # ------------------------------------------------------------------ accessors

    @property
    def version(self) -> str:
        return self._config.version

    @property
    def config(self) -> LoadedConfig:
        return self._config

    @property
    def catalog(self) -> Catalog:
        return self._catalog

    @property
    def registry(self) -> SemanticRegistry | None:
        return self._registry

    def role_def(self, ctx: CallContext) -> RoleDef | None:
        """The active role's definition; None when the role is not one of the principal's
        roles or is not defined (then every check denies)."""
        if ctx.role not in ctx.principal.roles:
            return None
        return self._policies.roles.get(ctx.role)

    def grants(self, ctx: CallContext) -> Sequence[Grant]:
        role = self.role_def(ctx)
        return role.grants if role is not None else ()

    def excluded_fields(self, ctx: CallContext, dataset: Address) -> frozenset[str]:
        """Lower-cased fields of a model dataset the active role may not read: the grant's
        column rules closed over the model's join keys (``warded.policy.keys``)."""
        if dataset.source != SEMANTIC_SOURCE or self.role_def(ctx) is None:
            return frozenset()
        key = (ctx.role, dataset.catalog, dataset.schema)
        closed = self._exclusions.get(key)
        if closed is None:
            closed = {}
            for loaded in self._config.models:
                model = loaded.model
                if (model.domain, model.name) == (dataset.catalog, dataset.schema):
                    closed = model_exclusions(self.grants(ctx), model)
                    break
            self._exclusions[key] = closed
        return closed.get(dataset.relation, frozenset())

    def principal_for(self, subject: str) -> Principal | None:
        """A principal as policies.yaml binds it (for explaining on someone's behalf)."""
        for binding in self._policies.principals:
            if binding.subject == subject:
                attributes = {
                    k: (tuple(v) if isinstance(v, list) else v)
                    for k, v in binding.attributes.items()
                }
                return Principal(
                    subject=binding.subject,
                    roles=tuple(binding.roles),
                    display_name=binding.display_name,
                    groups=tuple(binding.groups),
                    attributes=attributes,
                )
        return None

    # ------------------------------------------------------------------ admission

    def active_role(self, principal: Principal, requested: str | None) -> str:
        if not principal.roles:
            raise WardedError(ErrorCode.ROLE_NOT_ASSIGNED, "You have no roles.")
        role = requested if requested is not None else principal.roles[0]
        if role not in principal.roles or role not in self._policies.roles:
            raise WardedError(
                ErrorCode.ROLE_NOT_ASSIGNED,
                f"Role {role!r} is not assigned to you.",
                candidates=[r for r in principal.roles if r in self._policies.roles],
            )
        return role

    def can(self, ctx: CallContext, path: NamespacePath, privilege: Privilege) -> bool:
        grants = self.grants(ctx)
        if not grants:
            return False
        if privilege is Privilege.DISCOVER:
            return discoverable(grants, path)
        return decide(grants, path, privilege)

    def can_query_source(self, ctx: CallContext, source: str) -> bool:
        if source == SEMANTIC_SOURCE:
            return False
        grants = self.grants(ctx)
        if not any(Privilege.QUERY in g.privileges for g in grants):
            return False
        return any(
            relation.is_physical and decide(grants, relation.address.path, Privilege.QUERY)
            for relation in self._catalog.relations(source=source)
            if relation.address.source == source
        )

    # ------------------------------------------------------------------ scan policies

    def mask_rule(
        self, role: RoleDef | None, address: Address, column: ColumnInfo
    ) -> tuple[MaskRule, str] | None:
        """First mask rule of the role matching the column by pattern or tag."""
        if role is None:
            return None
        tags = effective_tags(self._config, address, column)
        for i, rule in enumerate(role.masks):
            if any(column_matches(p, address, column.name) for p in rule.columns) or (
                tags & set(rule.tags)
            ):
                return rule, rule.name or f"masks[{i}]"
        return None

    def _unhidden_tags(self, ctx: CallContext, relation: Relation) -> frozenset[str]:
        grant = most_specific_grant(self.grants(ctx), relation.address.path)
        columns_rule = grant.columns if grant is not None else None
        return frozenset(columns_rule.allow_restricted_tags if columns_rule is not None else ())

    def _restricted_for(
        self, relation: Relation, column: ColumnInfo, unhidden: frozenset[str]
    ) -> bool:
        tags = effective_tags(self._config, relation.address, column)
        return bool((tags & self._restricted) - unhidden)

    def hidden_columns(self, ctx: CallContext, relation: Relation) -> frozenset[str]:
        """Lower-cased columns of a physical relation that restricted tags hide from the
        active role (no grant unhides them). A hidden column behaves as if it did not
        exist: in SQL, search, describe, explain and semantic fields alike."""
        if not relation.is_physical:
            return frozenset()
        unhidden = self._unhidden_tags(ctx, relation)
        return frozenset(
            c.name.lower() for c in relation.columns if self._restricted_for(relation, c, unhidden)
        )

    def hidden_fields(self, ctx: CallContext, dataset: Address) -> frozenset[str]:
        """Lower-cased fields of a model dataset whose expression reads a column that
        restricted tags hide from the active role. They behave as if they did not exist
        (UNKNOWN_DIMENSION, absent from describe and search), exactly like the column."""
        registry = self._registry
        if registry is None or dataset.source != SEMANTIC_SOURCE:
            return frozenset()
        try:
            view = registry.dataset(dataset)
            physical = self._catalog.get(view.physical)
        except WardedError:
            return frozenset()
        hidden = self.hidden_columns(ctx, physical)
        if not hidden:
            return frozenset()
        return frozenset(
            f.name.lower() for f in view.fields if _reads_any(f.expression_sql, hidden)
        )

    def column_policy(self, ctx: CallContext, relation: Relation, path: ScanPath) -> _Columns:
        """Visible, denied and hidden columns, and masks, for one role on one relation."""
        role = self.role_def(ctx)
        grant = most_specific_grant(self.grants(ctx), relation.address.path)
        columns_rule = grant.columns if grant is not None else None
        unhidden = self._unhidden_tags(ctx, relation)
        visible: list[ColumnInfo] = []
        denied: list[str] = []
        hidden = 0
        masks: dict[str, MaskApplied] = {}
        specs: dict[str, MaskSpec] = {}
        for column in relation.columns:
            if self._restricted_for(relation, column, unhidden):
                hidden += 1
                continue
            if path == "sql" and not column_allowed(columns_rule, column.name):
                denied.append(column.name)
                continue
            visible.append(column)
            matched = self.mask_rule(role, relation.address, column)
            if matched is not None:
                rule, name = matched
                masks[column.name] = MaskApplied(column.name, rule.mask.kind, name)
                specs[column.name] = rule.mask
        return _Columns(tuple(visible), tuple(denied), hidden, masks, specs)

    def row_stance(self, relation: Relation) -> RowSecurity:
        return row_security(self._config, relation)

    def matching_filters(self, role: RoleDef | None, address: Address) -> list[tuple[int, str]]:
        """(index, name) of the role's row filters whose relation pattern matches."""
        if role is None:
            return []
        return [
            (i, f.name or f"row_filters[{i}]")
            for i, f in enumerate(role.row_filters)
            if relation_matches(f.relation, address)
        ]

    def parent_scan(
        self, ctx: CallContext, child: Address, chain: tuple[Address, ...]
    ) -> ParentScan:
        """``via`` parent builder: the parent's backend table with its own row predicate."""

        def build(parent: Address) -> exp.Select:
            path = (*chain, child)
            if parent in path:
                raise WardedError(ErrorCode.CONFIG_INVALID, f"via rules form a cycle at {parent}")
            if len(path) > MAX_VIA_DEPTH:
                raise WardedError(
                    ErrorCode.CONFIG_INVALID, f"via rules nest deeper than {MAX_VIA_DEPTH}"
                )
            if parent.source != child.source:
                raise WardedError(
                    ErrorCode.CONFIG_INVALID, f"via parent {parent} is in another source"
                )
            try:
                relation = self._catalog.get(parent)
            except WardedError:
                raise WardedError(
                    ErrorCode.CONFIG_INVALID, f"via parent {parent} does not exist"
                ) from None
            predicate, _ = self.row_policy(ctx, relation, path)
            select = exp.select(exp.Star()).from_(backend_table(relation))
            return select.where(predicate) if predicate is not None else select

        return build

    def row_policy(
        self, ctx: CallContext, relation: Relation, chain: tuple[Address, ...] = ()
    ) -> tuple[exp.Expr | None, tuple[RowRuleApplied, ...]]:
        """AND of the role's matching row filters. Raises ROW_POLICY_MISSING for a
        ``required`` relation with no matching filter, ATTRIBUTE_MISSING for a rule that
        needs an attribute the principal lacks."""
        role = self.role_def(ctx)
        matched = self.matching_filters(role, relation.address)
        if not matched:
            if self.row_stance(relation) is RowSecurity.REQUIRED:
                where = (
                    f" {relation.address}"
                    if self.can(ctx, relation.address.path, Privilege.DISCOVER)
                    else ""
                )
                raise WardedError(
                    ErrorCode.ROW_POLICY_MISSING,
                    f"Role {ctx.role!r} has no row rule for the relation{where}, which"
                    " requires one.",
                )
            return None, ()
        assert role is not None
        build = self.parent_scan(ctx, relation.address, chain)
        predicates: list[exp.Expr] = []
        applied: list[RowRuleApplied] = []
        for index, name in matched:
            predicate = compile_rule(
                role.row_filters[index].rule,
                principal=ctx.principal,
                relation=relation.address,
                parent_scan=build,
                named=self._policies.row_rules,
            )
            applied.append(
                RowRuleApplied(
                    name=name,
                    predicate_sql=display_sql(predicate) if predicate is not None else None,
                    restricts=predicate is not None,
                )
            )
            if predicate is not None:
                predicates.append(predicate)
        if not predicates:
            return None, tuple(applied)
        combined = predicates[0] if len(predicates) == 1 else exp.and_(*predicates)
        return combined, tuple(applied)

    def _policy(
        self, ctx: CallContext, relation: Relation, path: ScanPath
    ) -> tuple[ScanPolicy, Mapping[str, MaskSpec]]:
        if not relation.is_physical:
            raise WardedError(
                ErrorCode.INTERNAL_ERROR, f"scan of non-physical relation {relation.address}"
            )
        columns = self.column_policy(ctx, relation, path)
        predicate, applied = self.row_policy(ctx, relation)
        policy = ScanPolicy(
            address=relation.address,
            role=ctx.role,
            path=path,
            visible_columns=columns.visible,
            denied_columns=columns.denied,
            hidden_column_count=columns.hidden,
            masks=dict(columns.masks),
            row_predicate=predicate,
            row_rules=applied,
        )
        return policy, columns.specs

    def scan_policy(
        self, ctx: CallContext, relation: Relation, *, path: Literal["sql", "semantic"]
    ) -> ScanPolicy:
        return self._policy(ctx, relation, path)[0]

    # ------------------------------------------------------------------ govern

    def govern(self, ctx: CallContext, bound: BoundQuery) -> GovernedQuery:
        if self.role_def(ctx) is None:
            raise WardedError(ErrorCode.ROLE_NOT_ASSIGNED, f"Role {ctx.role!r} is not assigned.")
        _check_structure(bound)
        self._admit(ctx, bound)
        path: ScanPath = "semantic" if bound.mode is QueryMode.SEMANTIC else "sql"

        relations: dict[str, Relation] = {}
        policies: dict[str, ScanPolicy] = {}
        specs: dict[str, Mapping[str, MaskSpec]] = {}
        cache: dict[Address, tuple[ScanPolicy, Mapping[str, MaskSpec]]] = {}
        for scan_id, scan in bound.scans.items():
            relation = self._catalog.get(scan.address)
            if scan.address not in cache:
                cache[scan.address] = self._policy(ctx, relation, path)
            relations[scan_id] = relation
            policies[scan_id], specs[scan_id] = cache[scan.address]

        schema: dict[str, list[tuple[str, DataType]]] = {}
        denied: dict[str, frozenset[str]] = {}
        for scan_id, policy in policies.items():
            table = scan_table_name(scan_id)
            schema[table] = [
                (
                    c.name,
                    masked_type(specs[scan_id][c.name], c.data_type)
                    if c.name in specs[scan_id]
                    else c.data_type,
                )
                for c in policy.visible_columns
            ]
            denied[table] = frozenset(policy.denied_columns)

        _check_join_columns(bound.ast, policies)
        qualified = _qualify.qualify_columns(
            bound.ast, schema=schema, denied=denied, dialect=bound.dialect
        )
        if not isinstance(qualified, exp.Query):
            raise WardedError(ErrorCode.INTERNAL_ERROR, "qualification did not return a query")
        _check_scan_columns(qualified, policies)

        scans = {
            scan_id: GovernedScan(
                scan_id=scan_id,
                address=relations[scan_id].address,
                source=relations[scan_id].address.source,
                select=_governed_select(relations[scan_id], policies[scan_id], specs[scan_id]),
                policy=policies[scan_id],
            )
            for scan_id in bound.scans
        }
        output = _output_columns(qualified, schema, policies, bound.dialect)
        seal = seal_governed(qualified, scans)
        return GovernedQuery(bound=bound, ast=qualified, scans=scans, output=output, seal=seal)

    def _admit(self, ctx: CallContext, bound: BoundQuery) -> None:
        if bound.mode is QueryMode.SQL:
            self._admit_sql_source(ctx, bound)
            admitted: set[Address] = set()
            for requested in bound.requested:
                if requested.address.is_semantic:
                    raise _fail_unknown(requested.kind, requested.address)
                self._admit_object(ctx, requested)
                admitted.add(requested.address)
            for scan in bound.scans.values():
                if scan.address.is_semantic:
                    raise WardedError(ErrorCode.INTERNAL_ERROR, "a scan names a semantic object")
                if scan.address not in admitted:  # the binder must request every scan
                    self._admit_object(ctx, RequestedObject(scan.address, RelationKind.TABLE))
                    admitted.add(scan.address)
                source = scan.address.source
                if bound.pinned_source is not None and source != bound.pinned_source:
                    raise WardedError(
                        ErrorCode.CROSS_SOURCE_DENIED,
                        f"The call is pinned to {bound.pinned_source!r}.",
                    )
                if not self.can_query_source(ctx, source):
                    raise WardedError(
                        ErrorCode.CROSS_SOURCE_DENIED,
                        f"Your role may not read source {source!r} with SQL.",
                    )
            return
        if bound.semantic is None or not any(
            r.kind is RelationKind.METRIC for r in bound.requested
        ):
            raise WardedError(ErrorCode.INTERNAL_ERROR, "semantic query without metric admission")
        for requested in bound.requested:
            if not requested.address.is_semantic:
                raise WardedError(ErrorCode.INTERNAL_ERROR, "semantic request names a table")
            self._admit_object(ctx, requested)
        for scan in bound.scans.values():
            if scan.address.is_semantic:
                raise WardedError(ErrorCode.INTERNAL_ERROR, "a scan names a semantic object")

    def _admit_sql_source(self, ctx: CallContext, bound: BoundQuery) -> None:
        """Raw SQL is a capability of the source, whatever the SQL names: a pinned call
        needs the source gate on that source, and a query that reads no table at all
        needs it on some source (defence in depth behind the service)."""
        pinned = bound.pinned_source
        if pinned is not None:
            if not self.can(ctx, NamespacePath((pinned,)), Privilege.DISCOVER):
                raise WardedError(
                    ErrorCode.UNKNOWN_SOURCE, f"No source named {pinned!r} is visible to you."
                )
            if not self.can_query_source(ctx, pinned):
                raise WardedError(
                    ErrorCode.RELATION_DENIED,
                    f"Your role may not query source {pinned!r} with SQL.",
                    details={"source": pinned},
                )
            return
        if not bound.scans and not any(
            self.can_query_source(ctx, s.name)
            for s in self._catalog.sources()
            if s.source_type is not None
        ):
            raise WardedError(ErrorCode.RELATION_DENIED, "Your role may not run SQL on any source.")

    def _admit_object(self, ctx: CallContext, requested: RequestedObject) -> None:
        path = requested.address.path
        if not self.can(ctx, path, Privilege.DISCOVER):
            raise _fail_unknown(requested.kind, requested.address)
        if not self.can(ctx, path, requested.privilege):
            raise WardedError(
                ErrorCode.RELATION_DENIED,
                f"Your role {ctx.role!r} can see {requested.address} but not query it.",
                hint="Call explain_grants on the object to see why.",
            )
        if not requested.columns:
            return
        if requested.address.is_semantic:  # model fields: the grant's column rules
            grant = most_specific_grant(self.grants(ctx), path)
            columns_rule = grant.columns if grant is not None else None
            closed = self.excluded_fields(ctx, requested.address)  # plus join keys to them
            refused = [
                c
                for c in sorted(requested.columns)
                if not column_allowed(columns_rule, c) or c.lower() in closed
            ]
        else:  # raw columns: only denied ones; hidden and unknown ones fail as UNKNOWN_COLUMN
            relation = self._catalog.get(requested.address)
            denied = {c.lower() for c in self.column_policy(ctx, relation, "sql").denied}
            refused = [c for c in sorted(requested.columns) if c.lower() in denied]
        if refused:
            raise WardedError(
                ErrorCode.COLUMN_DENIED,
                f"Your role {ctx.role!r} may not read {refused[0]!r} of {requested.address}.",
                details={"column": refused[0], "relation": str(requested.address)},
            )

    # ------------------------------------------------------------------ explain, lint

    def explain_grants(self, ctx: CallContext, request: ExplainGrantsRequest) -> GrantExplanation:
        return _explain.explain_grants(self, ctx, request)

    def audit_grants(self, ctx: CallContext, request: AuditGrantsRequest) -> AuditGrantsResponse:
        return _explain.audit_grants(self, ctx, request)

    def lint(self) -> Sequence[LintFinding]:
        return _lint.lint_policies(self._config, self._catalog)

    def acting_as(self, ctx: CallContext, principal: Principal, role: str) -> CallContext:
        """A copy of ``ctx`` evaluated for another principal (explain on behalf)."""
        return replace(ctx, principal=principal, role=role)


# =========================================================================== govern helpers


@cache
def _expression_columns(expression_sql: str) -> frozenset[str] | None:
    """Lower-cased column names a model field's expression reads, or None when the
    expression cannot be read (the field then counts as reading every column)."""
    try:
        tree = sqlglot.parse_one(expression_sql, read=CANONICAL_DIALECT)
    except sqlglot.errors.SqlglotError:
        return None
    return frozenset(c.name.lower() for c in tree.find_all(exp.Column))


def _reads_any(expression_sql: str, columns: frozenset[str]) -> bool:
    read = _expression_columns(expression_sql)
    return read is None or bool(read & columns)


def _governed_select(
    relation: Relation, policy: ScanPolicy, specs: Mapping[str, MaskSpec]
) -> exp.Select:
    projections: list[exp.Expr] = []
    for column in policy.visible_columns:
        raw = scan_column(column.name)
        spec = specs.get(column.name)
        if spec is None:
            projections.append(raw)
        else:
            masked = mask_expression(raw, spec, data_type=column.data_type)
            projections.append(exp.Alias(this=masked, alias=ident(column.name)))
    if not projections:  # every column denied or hidden: rows only (COUNT(*) still works)
        projections.append(exp.Alias(this=exp.null(), alias=ident("__warded_none")))
    select = exp.select(*projections).from_(backend_table(relation))
    if policy.row_predicate is not None:
        select = select.where(policy.row_predicate.copy())
    return select


def _scan_id_of(table: exp.Table) -> str | None:
    name = table.name
    if (
        isinstance(table.this, exp.Identifier)
        and name.startswith(SCAN_TABLE_PREFIX)
        and not table.args.get("db")
        and not table.args.get("catalog")
    ):
        return name[len(SCAN_TABLE_PREFIX) :]
    return None


def _check_structure(bound: BoundQuery) -> None:
    """Every table in the bound AST is a scan reference with a ScanRef, or a CTE source
    in its own scope (SQLGlot scope analysis, independent of the binder's own scoping).
    In SQL mode a CTE must also carry the binder's reserved name, so no caller-written
    table name can reach a backend. Anything else fails closed with INTERNAL_ERROR."""
    ids = {scan_id for scan_id, _ in iter_scan_refs(bound.ast)}
    unknown = ids - set(bound.scans)
    if unknown:
        raise WardedError(ErrorCode.INTERNAL_ERROR, f"scan references without scans: {unknown}")

    def is_scan(table: exp.Table) -> bool:
        return _scan_id_of(table) is not None

    if unbound_tables(bound.ast, is_scan=is_scan):
        raise WardedError(ErrorCode.INTERNAL_ERROR, "the bound query reads an unbound table")
    if bound.mode is QueryMode.SQL:
        for table in bound.ast.find_all(exp.Table):
            if not is_scan(table) and not is_reserved_cte(table.name):
                raise WardedError(
                    ErrorCode.INTERNAL_ERROR, "the bound query keeps a caller-written table name"
                )


def _scopes(ast: exp.Expr) -> list[Scope]:
    try:
        return list(traverse_scope(ast))
    except OptimizeError:
        return []


def _lookup(scope: Scope, name: str) -> exp.Table | Scope | None:
    current: Scope | None = scope
    while current is not None:
        source = current.sources.get(name)
        if source is not None:
            return source if isinstance(source, (exp.Table, Scope)) else None
        current = current.parent
    return None


def _visible_names(policy: ScanPolicy) -> set[str]:
    return {c.name.lower() for c in policy.visible_columns}


def _source_columns(source: exp.Table | Scope, policies: Mapping[str, ScanPolicy]) -> set[str]:
    """Lowercase column names a join source exposes to the caller. A scan exposes its
    visible columns; a derived table its output names (stars count every visible column
    of the scans inside it, an over-approximation that can only refuse more)."""
    if isinstance(source, exp.Table):
        scan_id = _scan_id_of(source)
        if scan_id is None or scan_id not in policies:
            return set()
        return _visible_names(policies[scan_id])
    expression = source.expression
    if not isinstance(expression, exp.Query):
        return set()
    names = {n.lower() for n in expression.named_selects}
    if "*" in names or any(isinstance(s, exp.Star) for s in expression.selects):
        for table in expression.find_all(exp.Table):
            scan_id = _scan_id_of(table)
            if scan_id is not None and scan_id in policies:
                names.update(_visible_names(policies[scan_id]))
    names.discard("*")
    return names


def _check_join_columns(ast: exp.Expr, policies: Mapping[str, ScanPolicy]) -> None:
    """NATURAL JOIN or USING on a column name the role may not read is COLUMN_DENIED:
    with the column dropped the join would silently change meaning."""
    for scope in _scopes(ast):
        select = scope.expression
        if not isinstance(select, exp.Select):
            continue
        joins = select.args.get("joins") or []
        if not joins:
            continue
        denied: dict[str, str] = {}  # lowercase column -> alias of the denying scan
        for alias, source in scope.sources.items():
            if isinstance(source, exp.Table):
                scan_id = _scan_id_of(source)
                if scan_id is not None and scan_id in policies:
                    for name in policies[scan_id].denied_columns:
                        denied[name.lower()] = alias
        if not denied:
            continue
        for join in joins:
            using = join.args.get("using") or []
            for item in using:
                name = item.name.lower()
                if name in denied:
                    raise _column_denied(name)
            if str(join.args.get("method") or "").upper() == "NATURAL":
                for name, owner in denied.items():
                    for alias, source in scope.sources.items():
                        if alias == owner or not isinstance(source, (exp.Table, Scope)):
                            continue
                        if name in _source_columns(source, policies):
                            raise _column_denied(name)


def _column_denied(name: str) -> WardedError:
    return WardedError(
        ErrorCode.COLUMN_DENIED,
        f"Your role may not read column {name!r}.",
        details={"column": name},
    )


def _scope_columns(scope: Scope) -> list[exp.Column]:
    """Columns of one scope, including the unqualified ones SQLGlot leaves out of
    ``Scope.columns`` (for example in HAVING, where they could be output aliases)."""
    found = list(scope.columns)
    seen = {id(c) for c in found}
    for column in scope.expression.find_all(exp.Column):
        if id(column) not in seen and column.find_ancestor(exp.Query) is scope.expression:
            found.append(column)
    return found


def _in_projection(column: exp.Expr, select: exp.Expr) -> bool:
    node: exp.Expr | None = column
    while node is not None and node is not select:
        if node.parent is select and node.arg_key == "expressions":
            return True
        node = node.parent
    return False


def _check_scan_columns(qualified: exp.Expr, policies: Mapping[str, ScanPolicy]) -> None:
    """Every column read from a scan must be one of its visible columns."""
    visible = {sid: {c.name.lower() for c in p.visible_columns} for sid, p in policies.items()}
    denied = {sid: {c.lower() for c in p.denied_columns} for sid, p in policies.items()}
    for scope in _scopes(qualified):
        select = scope.expression
        projections = select.expressions if isinstance(select, exp.Select) else []
        aliases = {p.alias.lower() for p in projections if isinstance(p, exp.Alias)}
        for column in _scope_columns(scope):
            if isinstance(column.this, exp.Star):
                continue
            name = column.name.lower()
            if column.table:
                source = _lookup(scope, column.table)
                if not isinstance(source, exp.Table):
                    continue
                scan_id = _scan_id_of(source)
                if scan_id is None or scan_id not in policies:
                    continue
                if name in visible[scan_id]:
                    continue
                if name in denied[scan_id]:
                    raise _column_denied(name)
                raise WardedError(
                    ErrorCode.UNKNOWN_COLUMN,
                    f"Unknown column {column.name!r}.",
                    candidates=sorted(c.name for c in policies[scan_id].visible_columns),
                )
            if name in aliases and not _in_projection(column, select):
                continue  # ORDER BY / HAVING / GROUP BY reference to an output alias
            for source in scope.sources.values():
                if isinstance(source, exp.Table):
                    scan_id = _scan_id_of(source)
                    if scan_id is not None and scan_id in denied and name in denied[scan_id]:
                        raise _column_denied(name)


def _output_columns(
    qualified: exp.Expr,
    schema: Mapping[str, Sequence[tuple[str, DataType]]],
    policies: Mapping[str, ScanPolicy],
    dialect: str,
) -> tuple[OutputColumn, ...]:
    lineage = _lineage.column_lineage(qualified, schema=schema, dialect=dialect)
    out: list[OutputColumn] = []
    for entry in lineage:
        masked = False
        refs: list[str] = []
        for scan_id, column in entry.inputs:
            sid = scan_id.removeprefix(SCAN_TABLE_PREFIX)
            policy = policies.get(sid)
            if policy is None:
                continue
            refs.append(str(ColumnRef(policy.address, column)))
            if column.lower() in {m.lower() for m in policy.masks}:
                masked = True
        out.append(
            OutputColumn(
                name=entry.output,
                data_type=entry.data_type,
                masked=masked,
                lineage=tuple(refs),
                transform=entry.transform,
            )
        )
    return tuple(out)


def build_policy_engine(
    config: LoadedConfig, catalog: Catalog, registry: SemanticRegistry
) -> PolicyEngine:
    """Build the engine and fail startup on lint *errors* (warnings are logged)."""
    engine = PolicyEngineImpl(config, catalog, registry)
    findings = list(engine.lint())
    for finding in findings:
        if finding.severity == "warning":
            log.warning("%s %s (%s)", finding.code, finding.message, finding.where)
        elif finding.severity == "info":
            log.info("%s %s (%s)", finding.code, finding.message, finding.where)
    errors = [f for f in findings if f.severity == "error"]
    if errors:
        first = errors[0]
        more = f" (+{len(errors) - 1} more)" if len(errors) > 1 else ""
        raise WardedError(
            ErrorCode.CONFIG_INVALID,
            f"{first.where}: {first.message}{more}",
            details={
                "errors": [{"code": f.code, "where": f.where, "msg": f.message} for f in errors]
            },
        )
    return engine
