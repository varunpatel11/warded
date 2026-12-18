"""Frozen value types behave as documented."""

from __future__ import annotations

import pytest

from warded.types import (
    Address,
    ColumnRef,
    DataType,
    NamespacePath,
    NodeType,
    format_part,
    split_path,
)


@pytest.mark.parametrize(
    ("text", "parts"),
    [
        ("", ()),
        ("shop", ("shop",)),
        ("shop.default.main.orders", ("shop", "default", "main", "orders")),
        ('shop.default.main."odd.name"', ("shop", "default", "main", "odd.name")),
        ('a."say ""hi"""', ("a", 'say "hi"')),
    ],
)
def test_split_path(text: str, parts: tuple[str, ...]) -> None:
    assert split_path(text) == parts


@pytest.mark.parametrize("bad", ["a..b", ".a", "a.", '"open', 'a"b"', '"x"y'])
def test_split_path_rejects(bad: str) -> None:
    with pytest.raises(ValueError, match=r".+"):
        split_path(bad)


def test_address_round_trip() -> None:
    a = Address.parse('shop.default.main."weird.table"')
    assert a.relation == "weird.table"
    assert Address.parse(str(a)) == a
    assert a.path.node_type is NodeType.RELATION
    assert not a.is_semantic
    assert Address.parse("semantic.default.commerce.revenue").is_semantic


def test_address_needs_four_parts() -> None:
    with pytest.raises(ValueError, match="exactly 4"):
        Address.parse("shop.orders")


def test_namespace_path_prefix_and_levels() -> None:
    root = NamespacePath.parse("")
    shop = NamespacePath.parse("shop")
    orders = NamespacePath.parse("shop.default.main.orders")
    assert root.node_type is None
    assert shop.node_type is NodeType.SOURCE
    assert root.is_prefix_of(orders)
    assert shop.is_prefix_of(orders)
    assert not orders.is_prefix_of(shop)
    assert orders.parent().parent() == NamespacePath.parse("shop.default")
    assert orders.to_address() == Address("shop", "default", "main", "orders")
    with pytest.raises(ValueError, match="at most 4"):
        NamespacePath(("a", "b", "c", "d", "e"))


def test_column_ref() -> None:
    ref = ColumnRef.parse("shop.default.main.customers.email")
    assert ref.relation == Address("shop", "default", "main", "customers")
    assert ref.column == "email"
    assert str(ref) == "shop.default.main.customers.email"


def test_format_part_quotes_only_when_needed() -> None:
    assert format_part("orders") == "orders"
    assert format_part("order items") == '"order items"'
    assert format_part('a"b') == '"a""b"'


def test_time_types() -> None:
    assert DataType.DATE.is_time
    assert DataType.DATETIME_TZ.is_time
    assert not DataType.STRING.is_time
