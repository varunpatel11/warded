"""explain_grants and audit_grants. Owner: WP-4.

explain_grants answers in the caller's terms (``Verdict``): allowed, allowed_filtered,
no_rows, discover_only, denied, not_configured, row_rule_missing, attribute_missing.
It never names objects the caller cannot discover; ``roles_that_allow`` is filled only
for callers holding ``audit`` or ``explain_any``. Explaining another principal needs
``explain_any`` and is audited with ``on_behalf_of``.

audit_grants (needs ``audit``) lists, per role and grant under a path, the privileges,
principals, excluded and masked columns, row rules, and risk flags: wildcard_grant,
allow_all_rows, unmasked_tagged_column, restricted_tag_allowed, no_row_rule,
view_exposed. It appends the lint findings for that path.

Choices made here:

- A name the caller cannot discover gets verdict ``denied`` with a neutral summary,
  whether or not it exists, so explain never confirms hidden objects. ``not_configured``
  is only shown to callers with ``audit`` or ``explain_any``.
- Refusals (explaining someone else without ``explain_any``, audit without ``audit``)
  raise PRIVILEGE_DENIED (family AUTH) with ``details.privilege``.
- Row rules of relations the caller cannot discover (for example the shop tables behind
  a metric that marketing may query) are listed by name and result only.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import JsonValue

from warded.config.models import Grant, RoleDef
from warded.context import CallContext
from warded.contracts import (
    AccessEntry,
    AuditGrantsRequest,
    AuditGrantsResponse,
    ColumnAccessView,
    ExplainGrantsRequest,
    GrantExplanation,
    GrantRef,
    RowRuleView,
    Verdict,
)
from warded.errors import ErrorCode, WardedError
from warded.policy.grants import allows, column_allowed, decide, most_specific_grant, overlaps
from warded.policy.patterns import effective_tags, is_false, relation_matches
from warded.policy.rules import explain_rule
from warded.results import NextStep
from warded.types import (
    SEMANTIC_SOURCE,
    Address,
    MaskKind,
    NamespacePath,
    Privilege,
    Relation,
    RelationKind,
)

if TYPE_CHECKING:
    from warded.policy.engine import PolicyEngineImpl

__all__ = ["audit_grants", "explain_grants"]

_ROOT = NamespacePath()

Flag = Literal[
    "wildcard_grant",
    "allow_all_rows",
    "unmasked_tagged_column",
    "restricted_tag_allowed",
    "no_row_rule",
    "view_exposed",
]


def _privileged(engine: PolicyEngineImpl, ctx: CallContext, path: NamespacePath) -> bool:
    return engine.can(ctx, path, Privilege.AUDIT) or engine.can(ctx, path, Privilege.EXPLAIN_ANY)


def _roles_that_allow(engine: PolicyEngineImpl, path: NamespacePath) -> list[str]:
    roles = engine.config.policies.roles
    return sorted(
        name for name, role in roles.items() if decide(role.grants, path, Privilege.QUERY)
    )


def _configured(engine: PolicyEngineImpl, path: NamespacePath) -> bool:
    roles = engine.config.policies.roles
    return any(decide(role.grants, path, Privilege.DISCOVER) for role in roles.values())


def _grant_ref(role: str, grant: Grant | None) -> GrantRef | None:
    if grant is None:
        return None
    return GrantRef(role=role, path=grant.path, privileges=list(grant.privileges))


def _neutral_denied(ctx: CallContext, written: str) -> GrantExplanation:
    return GrantExplanation(
        subject=ctx.subject,
        role=ctx.role,
        object=written,
        verdict="denied",
        summary=f"Role {ctx.role!r} has no grant that lets it see {written!r}.",
        next_steps=[
            NextStep(
                tool="list_namespace",
                arguments={"path": ""},
                why="See what this role can discover.",
            )
        ],
    )


def _resolve(
    engine: PolicyEngineImpl, resolver: CallContext, name: str
) -> Relation | NamespacePath | None:
    """The relation or namespace node ``name`` refers to, as ``resolver`` can see it."""

    def visible(path: NamespacePath) -> bool:
        return engine.can(resolver, path, Privilege.DISCOVER)

    try:
        return engine.catalog.resolve(name, visible=visible)
    except WardedError as exc:
        if exc.code is ErrorCode.AMBIGUOUS_NAME:
            raise
    try:
        path = NamespacePath.parse(name)
    except ValueError:
        return None
    if path.depth == 0 or path.depth > 3 or not visible(path):
        return None
    try:
        siblings = engine.catalog.children(path.parent())
    except WardedError:
        return None
    if any(child.path == path for child in siblings):
        return path
    return None


def _target(
    engine: PolicyEngineImpl, ctx: CallContext, request: ExplainGrantsRequest
) -> tuple[CallContext, bool]:
    """The context to evaluate for, and whether it is on someone else's behalf."""
    if request.principal is None or request.principal == ctx.subject:
        return ctx, False
    allowed = engine.can(ctx, _ROOT, Privilege.EXPLAIN_ANY)
    if not allowed and request.object:
        found = _resolve(engine, ctx, request.object)
        if found is not None:
            path = found.address.path if isinstance(found, Relation) else found
            allowed = engine.can(ctx, path, Privilege.EXPLAIN_ANY)
    if not allowed:
        raise WardedError(
            ErrorCode.PRIVILEGE_DENIED,
            "Explaining another principal needs the explain_any privilege.",
            hint="Omit 'principal' to explain your own access.",
            details={"privilege": Privilege.EXPLAIN_ANY.value},
        )
    target = engine.principal_for(request.principal)
    if target is None:
        raise WardedError(ErrorCode.INVALID_REQUEST, f"Unknown principal {request.principal!r}.")
    if request.role is not None and request.role in target.roles:
        role = request.role
    else:
        role = target.roles[0] if target.roles else ""
    return engine.acting_as(ctx, target, role), True


def explain_grants(
    engine: PolicyEngineImpl, ctx: CallContext, request: ExplainGrantsRequest
) -> GrantExplanation:
    target, on_behalf = _target(engine, ctx, request)
    if not target.principal.roles or engine.role_def(target) is None:
        return GrantExplanation(
            subject=target.subject,
            role=target.role,
            object=request.object,
            verdict="denied",
            summary=f"{target.subject!r} has no role, so every object is denied.",
        )
    if not request.object:
        return _summary(engine, target)
    found = _resolve(engine, ctx, request.object)
    if found is None:
        if on_behalf:
            raise WardedError(ErrorCode.UNKNOWN_RELATION, f"Unknown object {request.object!r}.")
        return _neutral_denied(target, request.object)
    if isinstance(found, NamespacePath):
        return _explain_node(engine, ctx, target, found)
    return _explain_relation(engine, ctx, target, found)


def _summary(engine: PolicyEngineImpl, target: CallContext) -> GrantExplanation:
    grants = engine.grants(target)
    queryable = [g.path for g in grants if allows(g, Privilege.QUERY)]
    browse = [g.path for g in grants if allows(g, Privilege.DISCOVER) and g.path not in queryable]
    verdict: Verdict
    if queryable:
        verdict = "allowed"
        summary = f"Role {target.role!r} can query under: {', '.join(queryable)}."
    elif browse:
        verdict = "discover_only"
        summary = f"Role {target.role!r} can only browse: {', '.join(browse)}."
    else:
        verdict = "denied"
        summary = f"Role {target.role!r} has no grants."
    if browse and queryable:
        summary += f" Browse only: {', '.join(browse)}."
    return GrantExplanation(
        subject=target.subject,
        role=target.role,
        verdict=verdict,
        summary=summary,
        next_steps=[
            NextStep(tool="list_namespace", arguments={"path": ""}, why="Browse what you can see.")
        ],
    )


def _explain_node(
    engine: PolicyEngineImpl, caller: CallContext, target: CallContext, path: NamespacePath
) -> GrantExplanation:
    grant = most_specific_grant(engine.grants(target), path)
    verdict: Verdict
    if engine.can(target, path, Privilege.QUERY):
        verdict, summary = "allowed", f"Role {target.role!r} can query objects under {path}."
    elif engine.can(target, path, Privilege.DISCOVER):
        verdict, summary = "discover_only", f"Role {target.role!r} can browse {path} only."
    else:
        verdict, summary = "denied", f"Role {target.role!r} has no grant on {path}."
    privileged = _privileged(engine, caller, path)
    if verdict == "denied" and privileged and not _configured(engine, path):
        verdict = "not_configured"
    return GrantExplanation(
        subject=target.subject,
        role=target.role,
        object=str(path),
        verdict=verdict,
        summary=summary,
        matched_grant=_grant_ref(target.role, grant),
        roles_that_allow=_roles_that_allow(engine, path) if privileged else [],
    )


def _physical_for(engine: PolicyEngineImpl, relation: Relation) -> list[Relation]:
    """Physical relations whose data policies apply when reading ``relation``."""
    if relation.is_physical:
        return [relation]
    registry = engine.registry
    if registry is None:
        return []
    datasets: list[Address] = []
    try:
        if relation.kind is RelationKind.MODEL:
            datasets = [relation.address]
        elif relation.kind is RelationKind.METRIC:
            datasets = list(registry.metric(relation.address).datasets)
        out: list[Relation] = []
        for dataset in datasets:
            physical = engine.catalog.get(registry.dataset(dataset).physical)
            if physical not in out:
                out.append(physical)
        return out
    except WardedError:
        return []


def _explain_relation(
    engine: PolicyEngineImpl, caller: CallContext, target: CallContext, relation: Relation
) -> GrantExplanation:
    path = relation.address.path
    grant = most_specific_grant(engine.grants(target), path)
    privileged = _privileged(engine, caller, path)
    matched = _grant_ref(target.role, grant)
    allow_roles = _roles_that_allow(engine, path) if privileged else []

    def make(
        verdict: Verdict,
        summary: str,
        columns: list[ColumnAccessView] | None = None,
        hidden: int = 0,
        rules: list[RowRuleView] | None = None,
        next_steps: list[NextStep] | None = None,
    ) -> GrantExplanation:
        return GrantExplanation(
            subject=target.subject,
            role=target.role,
            object=str(relation.address),
            verdict=verdict,
            summary=summary,
            matched_grant=matched,
            columns=columns or [],
            hidden_column_count=hidden,
            row_rules=rules or [],
            roles_that_allow=allow_roles,
            next_steps=next_steps or [],
        )

    who = "You" if target.subject == caller.subject else repr(target.subject)
    verdict: Verdict
    if not engine.can(target, path, Privilege.DISCOVER):
        verdict = "not_configured" if privileged and not _configured(engine, path) else "denied"
        return make(verdict, f"Role {target.role!r} has no grant that covers {relation.address}.")
    columns, hidden = _column_views(engine, target, relation)
    if not engine.can(target, path, Privilege.QUERY):
        return make(
            "discover_only", f"{who} can see {relation.address} but not query it.", columns, hidden
        )

    physical = _physical_for(engine, relation)
    path_kind: Literal["sql", "semantic"] = "sql" if relation.is_physical else "semantic"
    rules: list[RowRuleView] = []
    verdict = "allowed"
    for table in physical:
        rules.extend(_rule_views(engine, caller, target, table))
        try:
            policy = engine.scan_policy(target, table, path=path_kind)
        except WardedError as exc:
            if exc.code is ErrorCode.ROW_POLICY_MISSING:
                verdict = "row_rule_missing"
            elif exc.code is ErrorCode.ATTRIBUTE_MISSING:
                verdict = "attribute_missing"
            else:
                raise
            break
        if is_false(policy.row_predicate):
            verdict = "no_rows"
        elif policy.filtered and verdict == "allowed":
            verdict = "allowed_filtered"
    summaries: dict[str, str] = {
        "allowed": f"{who} can query {relation.address}; no row rule narrows it.",
        "allowed_filtered": f"{who} can query {relation.address}; row rules narrow the rows.",
        "no_rows": f"{who} can query {relation.address}, but the row rules match no row.",
        "row_rule_missing": (
            f"{relation.address} requires a row rule and role {target.role!r} has none."
        ),
        "attribute_missing": (
            f"A row rule on {relation.address} needs an identity attribute {who.lower()}"
            " do not have."
            if who == "You"
            else f"A row rule on {relation.address} needs an attribute {who} lacks."
        ),
    }
    return make(
        verdict,
        summaries[verdict],
        columns,
        hidden,
        rules,
        [
            NextStep(
                tool="describe_relation",
                arguments={"name": str(relation.address)},
                why="See the columns and how to query them.",
            )
        ],
    )


def _column_views(
    engine: PolicyEngineImpl, target: CallContext, relation: Relation
) -> tuple[list[ColumnAccessView], int]:
    grant = most_specific_grant(engine.grants(target), relation.address.path)
    grant_rule = f"grant {grant.path}" if grant is not None else None
    if relation.is_physical:
        cols = engine.column_policy(target, relation, "sql")
        views: list[ColumnAccessView] = []
        for column in relation.columns:
            if column.name in cols.denied:
                views.append(ColumnAccessView(name=column.name, access="denied", rule=grant_rule))
            elif column.name in cols.masks:
                mask = cols.masks[column.name]
                views.append(
                    ColumnAccessView(
                        name=column.name, access="masked", mask=mask.kind, rule=mask.rule
                    )
                )
            elif any(c.name == column.name for c in cols.visible):
                views.append(ColumnAccessView(name=column.name, access="clear", rule=grant_rule))
        return views, cols.hidden
    if relation.kind is not RelationKind.MODEL:
        return [], 0
    masked: dict[str, MaskKind] = {}
    for table in _physical_for(engine, relation):
        cols = engine.column_policy(target, table, "semantic")
        masked.update({k.lower(): m.kind for k, m in cols.masks.items()})
    # A field is hidden when its expression reads a column restricted tags hide, whatever
    # the field is called (security review 3: matching by name listed it as clear).
    hidden_names = engine.hidden_fields(target, relation.address)
    columns_rule = grant.columns if grant is not None else None
    closed = engine.excluded_fields(target, relation.address)  # join keys to excluded fields
    views = []
    hidden = 0
    for field in relation.columns:
        key = field.name.lower()
        if key in hidden_names:
            hidden += 1
        elif not column_allowed(columns_rule, field.name) or key in closed:
            views.append(ColumnAccessView(name=field.name, access="denied", rule=grant_rule))
        elif key in masked:
            views.append(ColumnAccessView(name=field.name, access="masked", mask=masked[key]))
        else:
            views.append(ColumnAccessView(name=field.name, access="clear", rule=grant_rule))
    return views, hidden


def _rule_views(
    engine: PolicyEngineImpl, caller: CallContext, target: CallContext, table: Relation
) -> list[RowRuleView]:
    role = engine.role_def(target)
    if role is None:
        return []
    shown = engine.can(caller, table.address.path, Privilege.DISCOVER)
    views: list[RowRuleView] = []
    for index, name in engine.matching_filters(role, table.address):
        view = explain_rule(
            role.row_filters[index].rule,
            name=name,
            principal=target.principal,
            relation=table.address,
            named=engine.config.policies.row_rules,
            parent_scan=engine.parent_scan(target, table.address, ()),
        )
        if shown:
            tree: dict[str, JsonValue] = dict(view.tree)
            tree["relation"] = str(table.address)
            views.append(view.model_copy(update={"tree": tree}))
        else:
            views.append(RowRuleView(name=name, result=view.result))
    return views


# =========================================================================== audit


def _covered_physical(
    engine: PolicyEngineImpl, grant: Grant, role: RoleDef, path: NamespacePath
) -> list[Relation]:
    """Physical relations this grant decides (it is their most specific grant) under
    ``path``; for semantic grants, the physical relations behind the covered datasets."""
    out: list[Relation] = []
    seen: set[Address] = set()

    def add(relation: Relation) -> None:
        if relation.address not in seen:
            seen.add(relation.address)
            out.append(relation)

    for relation in engine.catalog.relations():
        if not relation.is_physical or not path.is_prefix_of(relation.address.path):
            continue
        if most_specific_grant(role.grants, relation.address.path) is grant:
            add(relation)
    for loaded in engine.config.models:
        model = loaded.model
        for dataset in model.datasets:
            address = Address(SEMANTIC_SOURCE, model.domain, model.name, dataset.name)
            if most_specific_grant(role.grants, address.path) is not grant:
                continue
            if not path.is_prefix_of(address.path):
                continue
            source = (
                dataset.source
                if isinstance(dataset.source, str)
                else ".".join(dataset.source.identifier)
            )
            try:
                add(engine.catalog.get(Address.parse(source)))
            except (ValueError, WardedError):
                continue
    return out


def audit_grants(
    engine: PolicyEngineImpl, ctx: CallContext, request: AuditGrantsRequest
) -> AuditGrantsResponse:
    try:
        path = NamespacePath.parse(request.path)
    except ValueError:
        raise WardedError(ErrorCode.INVALID_REQUEST, f"Invalid path {request.path!r}.") from None
    if not engine.can(ctx, path, Privilege.AUDIT):
        raise WardedError(
            ErrorCode.PRIVILEGE_DENIED,
            "audit_grants needs the audit privilege on this path.",
            hint="Use explain_grants to see your own access.",
            details={"privilege": Privilege.AUDIT.value, "path": request.path},
        )
    policies = engine.config.policies
    restricted = set(policies.defaults.restricted_tags)
    entries: list[AccessEntry] = []
    for role_name, role in policies.roles.items():
        principals = sorted(p.subject for p in policies.principals if role_name in p.roles)
        for grant in role.grants:
            if not overlaps(grant, path):
                continue
            flags: list[Flag] = []
            if grant.path.strip() == "*":
                flags.append("wildcard_grant")
            if grant.columns is not None and grant.columns.allow_restricted_tags:
                flags.append("restricted_tag_allowed")
            masked: dict[str, MaskKind] = {}
            rules: list[str] = []
            queryable = allows(grant, Privilege.QUERY)
            covered = _covered_physical(engine, grant, role, path) if queryable else []
            for relation in covered:
                if relation.kind is RelationKind.VIEW and "view_exposed" not in flags:
                    flags.append("view_exposed")
                matched = [
                    (f.name or f"row_filters[{i}]", f)
                    for i, f in enumerate(role.row_filters)
                    if relation_matches(f.relation, relation.address)
                ]
                if not matched and "no_row_rule" not in flags:
                    flags.append("no_row_rule")
                for name, row_filter in matched:
                    if name not in rules:
                        rules.append(name)
                    if row_filter.rule.allow_all and "allow_all_rows" not in flags:
                        flags.append("allow_all_rows")
                sql_path = grant.path.split(".")[0] != SEMANTIC_SOURCE
                for column in relation.columns:
                    tags = effective_tags(engine.config, relation.address, column)
                    if sql_path and not column_allowed(grant.columns, column.name):
                        continue
                    unhidden = set(grant.columns.allow_restricted_tags) if grant.columns else set()
                    if (tags & restricted) - unhidden:
                        continue
                    mask = engine.mask_rule(role, relation.address, column)
                    if mask is not None:
                        masked[f"{relation.address}.{column.name}"] = mask[0].mask.kind
                    elif tags - restricted and "unmasked_tagged_column" not in flags:
                        flags.append("unmasked_tagged_column")
            entries.append(
                AccessEntry(
                    role=role_name,
                    path=grant.path,
                    privileges=list(grant.privileges),
                    principals=principals,
                    columns_excluded=list(grant.columns.exclude) if grant.columns else [],
                    columns_masked=masked,
                    row_rules=rules,
                    flags=flags,
                )
            )
    findings = list(engine.lint())
    if path.depth:
        prefix = str(path)
        findings = [f for f in findings if prefix in f.message or prefix in f.where]
    return AuditGrantsResponse(path=request.path, entries=entries, findings=findings)
