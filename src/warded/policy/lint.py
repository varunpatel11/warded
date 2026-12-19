"""Policy linter. Owner: WP-4.

Stable codes (``LintFinding.code``), severity in brackets:

- POLICY_DANGLING_GRANT [error]: a grant's ``path`` matches nothing in the catalog
- POLICY_DANGLING_RULE [error]: a row filter, mask column, tag pattern or ``use`` names
  nothing that exists
- POLICY_RULE_COLUMN_UNKNOWN [error]: a row rule references a column the relation lacks
- POLICY_VIA_CYCLE [error] / POLICY_VIA_CROSS_SOURCE [error]
- POLICY_ROW_RULE_MISSING [error]: a ``required`` relation is queryable by a role with
  no matching row rule
- POLICY_WILDCARD_GRANT [warning]: ``path: '*'`` outside an admin-like role
- POLICY_UNMASKED_TAG [warning]: a role can read a column tagged ``pii`` without a mask
- POLICY_EMPTY_ROLE [warning]: a role with no grants; POLICY_UNUSED_ROLE [info]
- POLICY_VIEW_EXPOSED [warning]: an exposed backend view has no row rule

Added by WP-4 (same naming scheme):

- POLICY_GRANT_COLUMN_UNKNOWN [error]: a grant's ``columns.include``/``exclude`` names a
  column (or model field) that no covered relation has. A dangling *exclude* is a silent
  exposure after a rename, so it is an error.
- POLICY_INVALID_RULE [error]: a row rule or mask expression that cannot compile (SQL that
  does not parse, a ``via`` with mismatched column lists, a ``use`` cycle)
- POLICY_DUPLICATE_GRANT [warning]: two grants of one role with the same path
- POLICY_ATTRIBUTE_UNBOUND [warning]: a principal bound to a role whose row rules need an
  attribute the principal lacks (every such call fails with ATTRIBUTE_MISSING)

Added at integration (security review F3):

- POLICY_KEY_EXPOSED [warning]: a join key equal to an excluded column stays readable.
  For model fields the engine already excludes such keys (``warded.policy.keys``); the
  finding asks for the exclusion to be written down. For raw SQL the engine cannot know
  foreign keys, so a column a model relationship joins to a denied column is reported
  and stays readable until the policy excludes it.

"Admin-like" means the grant itself holds ``audit``. POLICY_UNMASKED_TAG skips admin-like
roles (their unmasked access is shown by ``review_grants`` as ``unmasked_tagged_column``).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Literal

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from warded.config.loader import LoadedConfig
from warded.config.models import Grant, MaskRule, RoleDef, RowRuleSpec
from warded.contracts import LintFinding
from warded.errors import WardedError
from warded.interfaces import Catalog
from warded.policy.grants import column_allowed, decide, grant_parts, most_specific_grant
from warded.policy.keys import (
    dataset_path,
    declared_exclusions,
    model_exclusions,
    physical_key_pairs,
)
from warded.policy.masks import parse_mask_sql
from warded.policy.patterns import (
    column_matches,
    effective_tags,
    parse_pattern,
    relation_matches,
    row_security,
)
from warded.policy.rules import MAX_VIA_DEPTH, rule_columns
from warded.types import (
    CANONICAL_DIALECT,
    SEMANTIC_SOURCE,
    Address,
    NamespacePath,
    Privilege,
    Relation,
    RelationKind,
    RowSecurity,
)

__all__ = ["lint_policies"]

Severity = Literal["error", "warning", "info"]

_TAG_PII = "pii"


class _Linter:
    def __init__(self, config: LoadedConfig, catalog: Catalog) -> None:
        self.config = config
        self.policies = config.policies
        self.file = config.project.policies
        self.findings: list[LintFinding] = []
        self.physical: list[Relation] = [r for r in catalog.relations() if r.is_physical]
        self.by_address = {r.address: r for r in self.physical}
        self.semantic = self._semantic_objects(catalog)
        self.known_paths = {r.address.path for r in self.physical} | set(self.semantic)
        self.sources = {s.name for s in catalog.sources()} | {SEMANTIC_SOURCE}

    # ---------------------------------------------------------------- helpers

    def add(self, code: str, severity: Severity, message: str, where: str) -> None:
        self.findings.append(
            LintFinding(
                code=code, severity=severity, message=message, where=f"{self.file}: {where}"
            )
        )

    def _semantic_objects(self, catalog: Catalog) -> dict[NamespacePath, tuple[str, ...]]:
        """Semantic address -> field names (datasets) or () (metrics), from the models
        and from whatever semantic relations the catalog already carries."""
        out: dict[NamespacePath, tuple[str, ...]] = {}
        for relation in catalog.relations(source=SEMANTIC_SOURCE):
            out[relation.address.path] = tuple(c.name for c in relation.columns)
        for loaded in self.config.models:
            model = loaded.model
            for dataset in model.datasets:
                path = NamespacePath((SEMANTIC_SOURCE, model.domain, model.name, dataset.name))
                out.setdefault(path, tuple(f.name for f in dataset.fields))
            for metric in model.metrics:
                path = NamespacePath((SEMANTIC_SOURCE, model.domain, model.name, metric.name))
                out.setdefault(path, ())
        return out

    def _dataset_physical(self) -> dict[NamespacePath, Address]:
        out: dict[NamespacePath, Address] = {}
        for loaded in self.config.models:
            model = loaded.model
            for dataset in model.datasets:
                source = (
                    dataset.source
                    if isinstance(dataset.source, str)
                    else ".".join(dataset.source.identifier)
                )
                try:
                    out[
                        NamespacePath((SEMANTIC_SOURCE, model.domain, model.name, dataset.name))
                    ] = Address.parse(source)
                except ValueError:
                    continue
        return out

    def _exists(self, parts: tuple[str, ...]) -> bool:
        if len(parts) == 1 and parts[0] in self.sources:
            return True
        return any(p.parts[: len(parts)] == parts for p in self.known_paths)

    def _admin_like(self, role: RoleDef) -> bool:
        return any(Privilege.AUDIT in g.privileges for g in role.grants)

    # ---------------------------------------------------------------- checks

    def run(self) -> list[LintFinding]:
        roles = self.policies.roles
        bound_roles = {r for p in self.policies.principals for r in p.roles}
        for name, role in roles.items():
            where = f"roles.{name}"
            if not role.grants:
                self.add("POLICY_EMPTY_ROLE", "warning", f"Role {name!r} has no grants.", where)
            if name not in bound_roles:
                self.add("POLICY_UNUSED_ROLE", "info", f"No principal has role {name!r}.", where)
            self._grants(name, role)
            self._masks(name, role)
            self._row_filters(name, role)
            self._reachability(name, role)
            self._exposed_keys(name, role)
        self._patterns()
        self._named_rules()
        self._attributes()
        self._views()
        return self.findings

    def _grants(self, name: str, role: RoleDef) -> None:
        seen: dict[str, int] = {}
        for i, grant in enumerate(role.grants):
            where = f"roles.{name}.grants[{i}]"
            if grant.path in seen:
                self.add(
                    "POLICY_DUPLICATE_GRANT",
                    "warning",
                    f"Role {name!r} has two grants on {grant.path!r}; the one with fewer"
                    " privileges decides.",
                    where,
                )
            seen[grant.path] = i
            parts = grant_parts(grant)
            if parts is None or (parts and not self._exists(parts)):
                self.add(
                    "POLICY_DANGLING_GRANT",
                    "error",
                    f"Grant path {grant.path!r} of role {name!r} matches nothing.",
                    where,
                )
                continue
            if parts == () and Privilege.AUDIT not in grant.privileges:
                self.add(
                    "POLICY_WILDCARD_GRANT",
                    "warning",
                    f"Role {name!r} has a wildcard grant but is not admin-like.",
                    where,
                )
            self._grant_columns(name, i, grant, parts)

    def _grant_columns(self, name: str, i: int, grant: Grant, parts: tuple[str, ...]) -> None:
        if grant.columns is None:
            return
        named = [*(grant.columns.include or []), *grant.columns.exclude]
        if not named:
            return
        available: set[str] = set()
        for relation in self.physical:
            if relation.address.path.parts[: len(parts)] == parts:
                available.update(c.name.lower() for c in relation.columns)
        for path, fields in self.semantic.items():
            if path.parts[: len(parts)] == parts:
                available.update(f.lower() for f in fields)
        for column in named:
            if column.lower() not in available:
                self.add(
                    "POLICY_GRANT_COLUMN_UNKNOWN",
                    "error",
                    f"Grant {grant.path!r} of role {name!r} names column {column!r}, which no"
                    " covered relation has.",
                    f"roles.{name}.grants[{i}].columns",
                )

    def _masks(self, name: str, role: RoleDef) -> None:
        tagged = (
            set().union(*self.policies.column_tags.values()) if self.policies.column_tags else set()
        )
        for relation in self.physical:
            for column in relation.columns:
                tagged.update(column.tags)
        for i, rule in enumerate(role.masks):
            where = f"roles.{name}.masks[{i}]"
            for pattern in rule.columns:
                if not self._column_pattern_matches(pattern):
                    self.add(
                        "POLICY_DANGLING_RULE",
                        "error",
                        f"Mask column pattern {pattern!r} of role {name!r} matches no column.",
                        where,
                    )
            for tag in rule.tags:
                if tag not in tagged:
                    self.add(
                        "POLICY_DANGLING_RULE",
                        "warning",
                        f"Mask tag {tag!r} of role {name!r} is on no column.",
                        where,
                    )
            if rule.mask.sql is not None:
                try:
                    parse_mask_sql(rule.mask.sql)
                except WardedError as exc:
                    self.add("POLICY_INVALID_RULE", "error", exc.message, where)

    def _column_pattern_matches(self, pattern: str) -> bool:
        return any(
            column_matches(pattern, r.address, c.name) for r in self.physical for c in r.columns
        )

    def _patterns(self) -> None:
        for pattern in self.policies.column_tags:
            if not self._column_pattern_matches(pattern):
                self.add(
                    "POLICY_DANGLING_RULE",
                    "error",
                    f"column_tags pattern {pattern!r} matches no column.",
                    f"column_tags[{pattern!r}]",
                )
        for pattern in self.policies.relation_security:
            if not any(relation_matches(pattern, r.address) for r in self.physical):
                self.add(
                    "POLICY_DANGLING_RULE",
                    "error",
                    f"relation_security pattern {pattern!r} matches no relation.",
                    f"relation_security[{pattern!r}]",
                )

    def _named_rules(self) -> None:
        named = self.policies.row_rules
        for rule_name, rule in named.items():
            self._check_uses(rule, named, f"row_rules.{rule_name}", (rule_name,))

    def _check_uses(
        self,
        rule: RowRuleSpec,
        named: Mapping[str, RowRuleSpec],
        where: str,
        stack: tuple[str, ...],
    ) -> None:
        if rule.use is not None:
            if rule.use not in named:
                self.add(
                    "POLICY_DANGLING_RULE",
                    "error",
                    f"Row rule 'use: {rule.use}' is undefined.",
                    where,
                )
            elif rule.use in stack:
                self.add(
                    "POLICY_INVALID_RULE", "error", f"Row rule {rule.use!r} uses itself.", where
                )
            else:
                self._check_uses(named[rule.use], named, where, (*stack, rule.use))
        for child in rule.any_of or rule.all_of or []:
            self._check_uses(child, named, where, stack)
        if (rule.any_of is not None and not rule.any_of) or (
            rule.all_of is not None and not rule.all_of
        ):
            self.add(
                "POLICY_INVALID_RULE",
                "warning",
                "An empty any_of/all_of matches no row (fail closed).",
                where,
            )
        if rule.via is not None:
            cols, pcols = rule.via.column, rule.via.parent_column
            n = 1 if isinstance(cols, str) else len(cols)
            m = 1 if isinstance(pcols, str) else len(pcols)
            if n != m or n == 0:
                self.add(
                    "POLICY_INVALID_RULE", "error", "via column lists differ in length.", where
                )
        if rule.sql is not None:
            try:
                sqlglot.parse_one(rule.sql, read=CANONICAL_DIALECT)
            except ParseError:
                self.add("POLICY_INVALID_RULE", "error", "Row rule SQL does not parse.", where)

    def _row_filters(self, name: str, role: RoleDef) -> None:
        named = self.policies.row_rules
        edges: dict[Address, set[Address]] = {}
        for i, row_filter in enumerate(role.row_filters):
            where = f"roles.{name}.row_filters[{i}]"
            self._check_uses(row_filter.rule, named, where, ())
            parts = parse_pattern(row_filter.relation)
            matched = [r for r in self.physical if relation_matches(row_filter.relation, r.address)]
            if parts is None or not matched:
                self.add(
                    "POLICY_DANGLING_RULE",
                    "error",
                    f"Row filter relation {row_filter.relation!r} of role {name!r} matches"
                    " nothing.",
                    where,
                )
                continue
            own, parents = rule_columns(row_filter.rule, named)
            for relation in matched:
                columns = {c.name.lower() for c in relation.columns}
                for column in own:
                    if column.lower() not in columns:
                        self.add(
                            "POLICY_RULE_COLUMN_UNKNOWN",
                            "error",
                            f"Row filter of role {name!r} reads column {column!r}, which"
                            f" {relation.address} lacks.",
                            where,
                        )
                for parent_text, parent_columns in parents:
                    self._via_parent(name, where, relation, parent_text, parent_columns, edges)
        self._cycles(name, edges)

    def _via_parent(
        self,
        role: str,
        where: str,
        relation: Relation,
        parent_text: str,
        parent_columns: Sequence[str],
        edges: dict[Address, set[Address]],
    ) -> None:
        try:
            parent = Address.parse(parent_text)
        except ValueError:
            parent = None
        if parent is None or parent not in self.by_address:
            self.add(
                "POLICY_DANGLING_RULE",
                "error",
                f"via parent {parent_text!r} of role {role!r} does not exist.",
                where,
            )
            return
        if parent.source != relation.address.source:
            self.add(
                "POLICY_VIA_CROSS_SOURCE",
                "error",
                f"via parent {parent} is in another source than {relation.address}.",
                where,
            )
        columns = {c.name.lower() for c in self.by_address[parent].columns}
        for column in parent_columns:
            if column.lower() not in columns:
                self.add(
                    "POLICY_RULE_COLUMN_UNKNOWN",
                    "error",
                    f"via parent column {column!r} is not a column of {parent}.",
                    where,
                )
        edges.setdefault(relation.address, set()).add(parent)

    def _cycles(self, role: str, edges: Mapping[Address, Iterable[Address]]) -> None:
        reported: set[Address] = set()

        def walk(node: Address, path: tuple[Address, ...]) -> None:
            if node in path:
                if node not in reported:
                    reported.add(node)
                    cycle = " -> ".join(str(a) for a in (*path[path.index(node) :], node))
                    self.add(
                        "POLICY_VIA_CYCLE",
                        "error",
                        f"via rules of role {role!r} form a cycle: {cycle}.",
                        f"roles.{role}.row_filters",
                    )
                return
            if len(path) > MAX_VIA_DEPTH:
                self.add(
                    "POLICY_VIA_CYCLE",
                    "error",
                    f"via rules of role {role!r} nest deeper than {MAX_VIA_DEPTH} at {node}.",
                    f"roles.{role}.row_filters",
                )
                return
            for parent in edges.get(node, ()):
                walk(parent, (*path, node))

        for start in list(edges):
            walk(start, ())

    def _reachable(self, role: RoleDef) -> dict[Address, Literal["sql", "semantic"]]:
        """Physical relations the role can read, and the path (SQL wins over semantic)."""
        out: dict[Address, Literal["sql", "semantic"]] = {}
        if not role.grants:
            return out
        datasets = self._dataset_physical()
        models: dict[tuple[str, ...], bool] = {}
        for path in self.semantic:
            key = path.parts[:3]
            if decide(role.grants, path, Privilege.QUERY):
                models[key] = True
        for path, physical in datasets.items():
            if models.get(path.parts[:3]):
                out[physical] = "semantic"
        for relation in self.physical:
            if decide(role.grants, relation.address.path, Privilege.QUERY):
                out[relation.address] = "sql"
        return out

    def _reachability(self, name: str, role: RoleDef) -> None:
        reachable = self._reachable(role)
        restricted = set(self.policies.defaults.restricted_tags)
        admin_like = self._admin_like(role)
        for address, path in reachable.items():
            relation = self.by_address.get(address)
            if relation is None:
                continue
            has_rule = any(relation_matches(f.relation, address) for f in role.row_filters)
            if not has_rule and row_security(self.config, relation) is RowSecurity.REQUIRED:
                self.add(
                    "POLICY_ROW_RULE_MISSING",
                    "error",
                    f"Role {name!r} can read {address}, which requires a row rule, and has none.",
                    f"roles.{name}.row_filters",
                )
            if admin_like:
                continue
            grant = most_specific_grant(role.grants, address.path)
            columns_rule = grant.columns if grant is not None and path == "sql" else None
            unhidden = (
                set(grant.columns.allow_restricted_tags) if grant and grant.columns else set()
            )
            for column in relation.columns:
                tags = effective_tags(self.config, address, column)
                if _TAG_PII not in tags or (tags & restricted) - unhidden:
                    continue
                if not column_allowed(columns_rule, column.name):
                    continue
                if not self._masked(role.masks, address, column.name, tags):
                    self.add(
                        "POLICY_UNMASKED_TAG",
                        "warning",
                        f"Role {name!r} can read pii column {address}.{column.name} unmasked.",
                        f"roles.{name}.masks",
                    )

    def _exposed_keys(self, name: str, role: RoleDef) -> None:
        """POLICY_KEY_EXPOSED: keys that join to an excluded field or a denied column."""
        if self._admin_like(role) or not role.grants:
            return
        for loaded in self.config.models:
            model = loaded.model
            declared = declared_exclusions(role.grants, model)
            closed = model_exclusions(role.grants, model)
            for dataset, fields in closed.items():
                if not decide(role.grants, dataset_path(model, dataset), Privilege.QUERY):
                    continue
                for field in sorted(fields - declared[dataset]):
                    self.add(
                        "POLICY_KEY_EXPOSED",
                        "warning",
                        f"Role {name!r} excludes a field that {model.name}.{dataset}.{field}"
                        " joins to; warded excludes the key too. Exclude it explicitly.",
                        f"roles.{name}.grants",
                    )
        reported: set[tuple[Address, str]] = set()
        models = [loaded.model for loaded in self.config.models]
        for denied, column, other, key, rel in physical_key_pairs(models, self._dataset_physical()):
            if (other, key) in reported:
                continue
            if not self._sql_denied(role, denied, column) or self._sql_denied(role, other, key):
                continue
            if not decide(role.grants, other.path, Privilege.QUERY):
                continue
            reported.add((other, key))
            self.add(
                "POLICY_KEY_EXPOSED",
                "warning",
                f"Role {name!r} cannot read {denied}.{column} with SQL, but {other}.{key} joins"
                f" to it (relationship {rel}) and stays readable.",
                f"roles.{name}.grants",
            )

    @staticmethod
    def _sql_denied(role: RoleDef, address: Address, column: str) -> bool:
        if not decide(role.grants, address.path, Privilege.QUERY):
            return False
        grant = most_specific_grant(role.grants, address.path)
        return grant is not None and not column_allowed(grant.columns, column)

    @staticmethod
    def _masked(
        masks: Sequence[MaskRule], address: Address, column: str, tags: frozenset[str]
    ) -> bool:
        return any(
            any(column_matches(p, address, column) for p in rule.columns) or (tags & set(rule.tags))
            for rule in masks
        )

    def _attributes(self) -> None:
        named = self.policies.row_rules
        for binding in self.policies.principals:
            for role_name in binding.roles:
                role = self.policies.roles.get(role_name)
                if role is None:
                    continue
                needed: set[str] = set()
                for row_filter in role.row_filters:
                    needed |= _attributes_used(row_filter.rule, named, ())
                missing = sorted(a for a in needed if a not in binding.attributes)
                if missing:
                    self.add(
                        "POLICY_ATTRIBUTE_UNBOUND",
                        "warning",
                        f"Principal {binding.subject!r} lacks attributes {missing} that row"
                        f" rules of role {role_name!r} need; such calls fail closed.",
                        f"principals[{binding.subject!r}]",
                    )

    def _views(self) -> None:
        for relation in self.physical:
            if relation.kind is not RelationKind.VIEW:
                continue
            covered = any(
                relation_matches(f.relation, relation.address)
                for role in self.policies.roles.values()
                for f in role.row_filters
            )
            if not covered:
                self.add(
                    "POLICY_VIEW_EXPOSED",
                    "warning",
                    f"Backend view {relation.address} is exposed with no row rule.",
                    "roles",
                )


def _attributes_used(
    rule: RowRuleSpec, named: Mapping[str, RowRuleSpec], stack: tuple[str, ...]
) -> set[str]:
    out: set[str] = set()
    if rule.attribute_equals is not None:
        out.add(rule.attribute_equals.attribute)
    if rule.sql is not None:
        try:
            tree = sqlglot.parse_one(rule.sql, read=CANONICAL_DIALECT)
        except ParseError:
            return out
        out.update(p.name for p in tree.find_all(exp.Placeholder) if p.name != "subject")
    for child in rule.any_of or rule.all_of or []:
        out |= _attributes_used(child, named, stack)
    if rule.use is not None and rule.use in named and rule.use not in stack:
        out |= _attributes_used(named[rule.use], named, (*stack, rule.use))
    return out


def lint_policies(config: LoadedConfig, catalog: Catalog) -> Sequence[LintFinding]:
    return _Linter(config, catalog).run()
