"""Row-rule compilation and evaluation. Owner: WP-4.

Primitives compile to canonical predicates over the relation's *raw* columns:

==================  ===========================================================
``attribute_equals``  ``col = 'v'`` or ``col IN ('a', 'b')`` from the attribute
``subject_equals``    ``col = '<subject>'``
``group_in``          ``col IN (<groups>)``; no groups -> FALSE
``via``               ``col IN (SELECT parent_col FROM <parent> WHERE <parent rule>)``
                      (same source only; cycles rejected by lint; depth <= 4)
``sql``               parsed canonical predicate; ``:name`` placeholders become literals
``allow_all``         no predicate (does not count as filtering)
``deny_all``          FALSE
``any_of``/``all_of`` OR / AND of children (an empty list is FALSE: fail closed)
``use``               the named rule from ``row_rules``
==================  ===========================================================

Values are bound as SQLGlot literals, never by string formatting. A missing attribute
raises ATTRIBUTE_MISSING (fail closed, never bind empty). An empty list attribute
yields FALSE. All row filters of the role matching a relation are AND-ed; if the
relation's row security is ``required`` and none match, raise ROW_POLICY_MISSING.

Columns in compiled predicates are qualified with ``SCAN_ALIAS`` (the governed scan's
table alias), so they always read the raw backend column even when the governed select
projects a masked value under the same name. ``use`` needs the top-level ``row_rules``:
pass them as ``named`` (an optional keyword added to the stub signature).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Final, Literal

import sqlglot
from pydantic import JsonValue
from sqlglot import exp
from sqlglot.errors import ParseError

from warded.config.models import RowRuleSpec
from warded.context import AttributeValue, Principal
from warded.contracts import RowRuleView
from warded.errors import ErrorCode, WardedError
from warded.policy.patterns import SCAN_ALIAS, display_sql, ident, is_false, scan_column
from warded.types import CANONICAL_DIALECT, Address

__all__ = ["MAX_VIA_DEPTH", "ParentScan", "compile_rule", "explain_rule", "rule_columns"]

ParentScan = Callable[[Address], exp.Select]
"""Builds the parent's governed key select for ``via`` rules (recursion through the engine).

The select reads the parent's backend table aliased ``SCAN_ALIAS`` and carries the
parent's own row predicate; ``compile_rule`` sets its projection to the key columns."""

MAX_VIA_DEPTH: Final = 4

Result = Literal["filter", "all_rows", "no_rows", "denied"]


def _config_error(message: str) -> WardedError:
    return WardedError(ErrorCode.CONFIG_INVALID, message)


def _attribute(principal: Principal, name: str, *, sql: bool = False) -> AttributeValue:
    if sql and name == "subject":
        return principal.subject
    if name not in principal.attributes:
        raise WardedError(
            ErrorCode.ATTRIBUTE_MISSING,
            f"A row rule needs the identity attribute {name!r}, which you do not have.",
            details={"attribute": name},
        )
    return principal.attributes[name]


def _membership(column: exp.Expr, values: tuple[str, ...]) -> exp.Expr:
    if not values:
        return exp.false()
    if len(values) == 1:
        return exp.EQ(this=column, expression=exp.Literal.string(values[0]))
    return exp.In(this=column, expressions=[exp.Literal.string(v) for v in values])


def _columns(value: str | list[str]) -> list[str]:
    return [value] if isinstance(value, str) else list(value)


class _Compiler:
    def __init__(
        self,
        principal: Principal,
        relation: Address,
        parent_scan: ParentScan,
        named: Mapping[str, RowRuleSpec],
    ) -> None:
        self.principal = principal
        self.relation = relation
        self.parent_scan = parent_scan
        self.named = named

    def compile(self, rule: RowRuleSpec, uses: tuple[str, ...]) -> exp.Expr | None:
        if rule.allow_all:
            return None
        if rule.deny_all:
            return exp.false()
        if rule.attribute_equals is not None:
            spec = rule.attribute_equals
            value = _attribute(self.principal, spec.attribute)
            values = (value,) if isinstance(value, str) else tuple(value)
            return _membership(scan_column(spec.column), values)
        if rule.subject_equals is not None:
            return exp.EQ(
                this=scan_column(rule.subject_equals.column),
                expression=exp.Literal.string(self.principal.subject),
            )
        if rule.group_in is not None:
            return _membership(scan_column(rule.group_in.column), tuple(self.principal.groups))
        if rule.via is not None:
            return self._via(rule)
        if rule.sql is not None:
            return self._sql(rule.sql)
        if rule.any_of is not None or rule.all_of is not None:
            children = rule.any_of if rule.any_of is not None else rule.all_of
            assert children is not None
            # Compile every child first: every attribute a rule uses is required.
            compiled = [self.compile(child, uses) for child in children]
            if not compiled:
                return exp.false()
            if rule.any_of is not None:
                if any(c is None for c in compiled):
                    return None
                return exp.or_(*[c for c in compiled if c is not None])
            kept = [c for c in compiled if c is not None]
            return exp.and_(*kept) if kept else None
        if rule.use is not None:
            if rule.use in uses:
                raise _config_error(f"row rule {rule.use!r} uses itself")
            target = self.named.get(rule.use)
            if target is None:
                raise _config_error(f"row rule {rule.use!r} is not defined in row_rules")
            return self.compile(target, (*uses, rule.use))
        raise _config_error("empty row rule")

    def _via(self, rule: RowRuleSpec) -> exp.Expr:
        via = rule.via
        assert via is not None
        cols, parent_cols = _columns(via.column), _columns(via.parent_column)
        if not cols or len(cols) != len(parent_cols):
            raise _config_error("a via rule needs as many columns as parent columns")
        try:
            parent = Address.parse(via.parent)
        except ValueError:
            raise _config_error(f"via parent {via.parent!r} is not a relation address") from None
        if parent.source != self.relation.source:
            raise _config_error(f"via parent {parent} is in another source than {self.relation}")
        select = self.parent_scan(parent).copy()
        select.set("expressions", [scan_column(c) for c in parent_cols])
        left: exp.Expr = (
            scan_column(cols[0])
            if len(cols) == 1
            else exp.Tuple(expressions=[scan_column(c) for c in cols])
        )
        return exp.In(this=left, query=exp.Subquery(this=select))

    def _sql(self, text: str) -> exp.Expr:
        try:
            tree = sqlglot.parse_one(text, read=CANONICAL_DIALECT)
        except ParseError as exc:
            raise _config_error(f"row rule SQL does not parse: {exc}") from None
        if isinstance(tree, exp.Query):
            raise _config_error("row rule SQL must be a predicate, not a query")
        root: list[exp.Expr] = [tree]

        def swap(node: exp.Expr, new: exp.Expr) -> None:
            if node is root[0]:
                root[0] = new
            else:
                node.replace(new)

        for placeholder in list(tree.find_all(exp.Placeholder)):
            name = placeholder.name
            if not name:
                raise _config_error("row rule SQL placeholders must be named (:name)")
            value = _attribute(self.principal, name, sql=True)
            parent = placeholder.parent
            if isinstance(value, str):
                swap(placeholder, exp.Literal.string(value))
            elif isinstance(parent, exp.In) and parent.expressions == [placeholder]:
                swap(parent, _membership(parent.this.copy(), tuple(value)))
            elif len(value) == 1:
                swap(placeholder, exp.Literal.string(value[0]))
            else:
                raise _config_error(
                    f"list attribute {name!r} can only be used as 'column IN (:{name})'"
                )
        tree = root[0]
        _qualify_outer(tree)
        return exp.Paren(this=tree)


def _qualify_outer(tree: exp.Expr) -> None:
    """Qualify the predicate's own unqualified columns with the scan alias (columns inside
    sub-selects belong to those sub-selects and are left alone)."""
    for column in list(tree.find_all(exp.Column)):
        if column.table or isinstance(column.this, exp.Star):
            continue
        if column.find_ancestor(exp.Query) is not None:
            continue
        column.set("table", exp.Identifier(this=SCAN_ALIAS, quoted=False))
        if isinstance(column.this, exp.Identifier) and not column.this.quoted:
            column.set("this", ident(column.this.name))


def compile_rule(
    rule: RowRuleSpec,
    *,
    principal: Principal,
    relation: Address,
    parent_scan: ParentScan,
    named: Mapping[str, RowRuleSpec] | None = None,
) -> exp.Expr | None:
    """Canonical predicate, or None for allow_all."""
    return _Compiler(principal, relation, parent_scan, named or {}).compile(rule, ())


# --------------------------------------------------------------------------- explain


def _symbolic_parent(parent: Address) -> exp.Select:
    table = exp.Table(
        this=ident(parent.relation),
        db=ident(parent.schema),
        catalog=ident(parent.catalog),
    )
    table.set("alias", exp.TableAlias(this=exp.Identifier(this=SCAN_ALIAS, quoted=False)))
    return exp.select(exp.Star()).from_(table)


class _Explainer:
    def __init__(self, principal: Principal, named: Mapping[str, RowRuleSpec]) -> None:
        self.principal = principal
        self.named = named

    def _value(self, name: str, *, sql: bool = False) -> tuple[JsonValue, bool]:
        if sql and name == "subject":
            return self.principal.subject, True
        if name not in self.principal.attributes:
            return None, False
        value = self.principal.attributes[name]
        return (value if isinstance(value, str) else list(value)), True

    def tree(self, rule: RowRuleSpec, uses: tuple[str, ...]) -> dict[str, JsonValue]:
        node: dict[str, JsonValue]
        if rule.allow_all:
            return {"type": "allow_all", "result": "all_rows"}
        if rule.deny_all:
            return {"type": "deny_all", "result": "no_rows"}
        if rule.attribute_equals is not None:
            spec = rule.attribute_equals
            value, present = self._value(spec.attribute)
            node = {"type": "attribute_equals", "column": spec.column, "attribute": spec.attribute}
            node["value"] = value
            if not present:
                node["missing"] = True
                node["result"] = "denied"
            else:
                node["result"] = "no_rows" if value == [] else "filter"
            return node
        if rule.subject_equals is not None:
            return {
                "type": "subject_equals",
                "column": rule.subject_equals.column,
                "value": self.principal.subject,
                "result": "filter",
            }
        if rule.group_in is not None:
            groups: list[JsonValue] = list(self.principal.groups)
            return {
                "type": "group_in",
                "column": rule.group_in.column,
                "value": groups,
                "result": "filter" if groups else "no_rows",
            }
        if rule.via is not None:
            column: JsonValue = (
                rule.via.column
                if isinstance(rule.via.column, str)
                else (list[JsonValue](rule.via.column))
            )
            parent_column: JsonValue = (
                rule.via.parent_column
                if isinstance(rule.via.parent_column, str)
                else list[JsonValue](rule.via.parent_column)
            )
            return {
                "type": "via",
                "column": column,
                "parent": rule.via.parent,
                "parent_column": parent_column,
                "result": "filter",
            }
        if rule.sql is not None:
            node = {"type": "sql", "sql": rule.sql, "result": "filter"}
            try:
                tree = sqlglot.parse_one(rule.sql, read=CANONICAL_DIALECT)
            except ParseError:
                node["result"] = "denied"
                node["error"] = "does not parse"
                return node
            values: dict[str, JsonValue] = {}
            for placeholder in tree.find_all(exp.Placeholder):
                value, present = self._value(placeholder.name, sql=True)
                values[placeholder.name] = value
                if not present:
                    node["result"] = "denied"
                    node["missing"] = True
            node["values"] = values
            return node
        if rule.any_of is not None or rule.all_of is not None:
            kind = "any_of" if rule.any_of is not None else "all_of"
            children_specs = rule.any_of if rule.any_of is not None else rule.all_of
            assert children_specs is not None
            children = [self.tree(child, uses) for child in children_specs]
            results = [str(c.get("result")) for c in children]
            result: Result
            if not children or "denied" in results:
                result = "no_rows" if not children else "denied"
            elif kind == "any_of":
                if "all_rows" in results:
                    result = "all_rows"
                elif all(r == "no_rows" for r in results):
                    result = "no_rows"
                else:
                    result = "filter"
            elif "no_rows" in results:
                result = "no_rows"
            elif all(r == "all_rows" for r in results):
                result = "all_rows"
            else:
                result = "filter"
            children_json: list[JsonValue] = list(children)
            return {"type": kind, "children": children_json, "result": result}
        if rule.use is not None:
            target = self.named.get(rule.use)
            if target is None or rule.use in uses:
                return {"type": "use", "rule": rule.use, "result": "denied", "error": "undefined"}
            child = self.tree(target, (*uses, rule.use))
            return {"type": "use", "rule": rule.use, "child": child, "result": child["result"]}
        return {"type": "empty", "result": "denied"}


def explain_rule(
    rule: RowRuleSpec,
    *,
    name: str,
    principal: Principal,
    relation: Address,
    named: Mapping[str, RowRuleSpec] | None = None,
    parent_scan: ParentScan | None = None,
) -> RowRuleView:
    """The rule as a tree with each leaf's bound value and result for this principal.

    ``named`` resolves ``use``; ``parent_scan`` (when given) shows the parent's real
    governed key select in ``via`` predicates instead of a symbolic one. Both are
    optional keywords added to the stub signature."""
    rules = named or {}
    tree = _Explainer(principal, rules).tree(rule, ())
    try:
        predicate = compile_rule(
            rule,
            principal=principal,
            relation=relation,
            parent_scan=parent_scan or _symbolic_parent,
            named=rules,
        )
    except WardedError as exc:
        tree["error"] = exc.code.value
        return RowRuleView(name=name, predicate=None, tree=tree, result="denied")
    result: Result
    if predicate is None:
        result = "all_rows"
    elif is_false(predicate):
        result = "no_rows"
    else:
        result = "filter"
    return RowRuleView(
        name=name,
        predicate=display_sql(predicate) if predicate is not None else None,
        tree=tree,
        result=result,
    )


def rule_columns(
    rule: RowRuleSpec, named: Mapping[str, RowRuleSpec], uses: tuple[str, ...] = ()
) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """Columns a rule reads on its own relation, and ``(parent, parent columns)`` pairs of
    its ``via`` rules (for the linter). Unknown ``use`` names are skipped here."""
    own: list[str] = []
    parents: list[tuple[str, list[str]]] = []
    if rule.attribute_equals is not None:
        own.append(rule.attribute_equals.column)
    elif rule.subject_equals is not None:
        own.append(rule.subject_equals.column)
    elif rule.group_in is not None:
        own.append(rule.group_in.column)
    elif rule.via is not None:
        own.extend(_columns(rule.via.column))
        parents.append((rule.via.parent, _columns(rule.via.parent_column)))
    elif rule.sql is not None:
        try:
            tree = sqlglot.parse_one(rule.sql, read=CANONICAL_DIALECT)
        except ParseError:
            return own, parents
        for column in tree.find_all(exp.Column):
            if (
                not column.table
                and not isinstance(column.this, exp.Star)
                and column.find_ancestor(exp.Query) is None
            ):
                own.append(column.name)
    elif rule.any_of is not None or rule.all_of is not None:
        for child in rule.any_of or rule.all_of or []:
            child_own, child_parents = rule_columns(child, named, uses)
            own.extend(child_own)
            parents.extend(child_parents)
    elif rule.use is not None and rule.use not in uses and rule.use in named:
        return rule_columns(named[rule.use], named, (*uses, rule.use))
    return own, parents
