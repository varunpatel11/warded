"""Field exclusions closed over join keys (security review F3).

A grant's ``columns`` rule excludes model fields per dataset. A relationship joins a
field of one dataset to a field of another by equality, so the two fields carry the same
values: excluding ``customers.id`` while ``orders.customer_id`` stays readable would hand
the excluded key back through the join column. ``model_exclusions`` therefore closes a
role's exclusions over every relationship of the model, in both directions, until
nothing changes. The engine refuses the closed set (COLUMN_DENIED), explain and describe
show it as denied, and lint reports the keys the closure added (POLICY_KEY_EXPOSED), so
a policy can say explicitly what it already enforces.

Only declared relationships are followed: the layer knows no other foreign keys. The
same physical column exposed through a dataset of another model, or through raw SQL, is
the policy author's decision; lint reports the raw SQL case when a model declares the
key (``physical_key_pairs``).
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence

import sqlglot
import sqlglot.errors
from sqlglot import exp

from warded.config.models import FieldDef, Grant, SemanticModelFile
from warded.policy.grants import column_allowed, most_specific_grant
from warded.types import CANONICAL_DIALECT, SEMANTIC_SOURCE, Address, NamespacePath

__all__ = [
    "dataset_path",
    "declared_exclusions",
    "model_exclusions",
    "physical_column",
    "physical_key_pairs",
]


def dataset_path(model: SemanticModelFile, dataset: str) -> NamespacePath:
    return NamespacePath((SEMANTIC_SOURCE, model.domain, model.name, dataset))


def declared_exclusions(
    grants: Sequence[Grant], model: SemanticModelFile
) -> dict[str, frozenset[str]]:
    """Dataset name -> lower-cased fields the role's grants exclude, as written."""
    out: dict[str, frozenset[str]] = {}
    for ds in model.datasets:
        grant = most_specific_grant(grants, dataset_path(model, ds.name))
        rule = grant.columns if grant is not None else None
        out[ds.name] = frozenset(
            f.name.lower() for f in ds.fields if not column_allowed(rule, f.name)
        )
    return out


def model_exclusions(
    grants: Sequence[Grant], model: SemanticModelFile
) -> dict[str, frozenset[str]]:
    """Dataset name -> lower-cased fields excluded for the role: the declared exclusions
    closed over the model's relationships (both directions, to a fixed point)."""
    excluded = {name: set(fields) for name, fields in declared_exclusions(grants, model).items()}
    changed = True
    while changed:
        changed = False
        for rel in model.relationships:
            left, right = excluded.get(rel.from_), excluded.get(rel.to)
            if left is None or right is None:
                continue
            for a, b in zip(rel.from_columns, rel.to_columns, strict=True):
                a, b = a.lower(), b.lower()
                if (a in left) != (b in right):
                    left.add(a)
                    right.add(b)
                    changed = True
    return {name: frozenset(fields) for name, fields in excluded.items()}


def physical_column(field: FieldDef) -> str | None:
    """The physical column a field reads, when it is a plain column (else None)."""
    if field.expression is None:
        return field.name
    text = field.expression.sql
    if text is None:
        return None
    try:
        node = sqlglot.parse_one(text, read=CANONICAL_DIALECT)
    except sqlglot.errors.ParseError:  # the registry reports broken expressions
        return None
    return node.name if isinstance(node, exp.Column) else None


def physical_key_pairs(
    models: Sequence[SemanticModelFile], physical_of: Mapping[NamespacePath, Address]
) -> Iterator[tuple[Address, str, Address, str, str]]:
    """(relation, column, other relation, other column, relationship) for every declared
    relationship whose fields are plain columns of physical relations, both directions."""
    for model in models:
        fields = {ds.name: {f.name: f for f in ds.fields} for ds in model.datasets}
        for rel in model.relationships:
            left = physical_of.get(dataset_path(model, rel.from_))
            right = physical_of.get(dataset_path(model, rel.to))
            if left is None or right is None:
                continue
            for a, b in zip(rel.from_columns, rel.to_columns, strict=True):
                fa, fb = fields[rel.from_].get(a), fields[rel.to].get(b)
                ca = physical_column(fa) if fa is not None else None
                cb = physical_column(fb) if fb is not None else None
                if ca is None or cb is None:
                    continue
                name = f"{model.name}.{rel.name}"
                yield left, ca, right, cb, name
                yield right, cb, left, ca, name
