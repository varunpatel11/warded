"""Apache Ossie 0.3 interchange: Ossie is the exchange format, not the authoring format.
Owner: WP-3.

Export rules: ``version: "0.3.0.dev0"``; measures become dataset-scoped metrics with
their aggregate ``expression``; simple metrics become model-scoped metrics whose
expression calls the measure (filters are folded into a CASE expression); ratio and
derived metrics become expressions over metric names; every warded extension
(domain, owner, time_grains, metric type and wiring, default_time_dimension, tags) is
kept under ``nonportable_extensions: [{vendor_name: warded, data: {...}}]`` so a round
trip is lossless. Dataset sources export as ``{kind: table, identifier: [...]}``.

Import rules: the inverse; Ossie model-scoped metrics with a single aggregate become a
measure plus a simple metric; anything not representable raises CONFIG_INVALID.

Ossie requires a field ``expression``; a warded field without one exports
``{sql: <name>}`` and the warded extension records that the expression was implicit.
"""

from __future__ import annotations

from typing import Any

import sqlglot
from pydantic import ValidationError
from sqlglot import exp
from sqlglot.errors import ParseError

from warded.config.models import (
    DatasetDef,
    FieldDef,
    MetricDef,
    SemanticModelFile,
)
from warded.errors import ErrorCode, WardedError
from warded.types import CANONICAL_DIALECT, split_path

__all__ = ["OSSIE_VERSION", "WARDED_VENDOR", "export_ossie", "import_ossie"]

OSSIE_VERSION = "0.3.0.dev0"
WARDED_VENDOR = "warded"
_MARK = "warded_model"  # key that tells warded's own export entry from user extensions


def _dump(obj: Any) -> Any:
    return obj.model_dump(mode="json", by_alias=True, exclude_none=True, exclude_defaults=True)


def _put(target: dict[str, Any], key: str, value: Any) -> None:
    if value is not None and value != [] and value != {}:
        target[key] = value


# =========================================================================== export


def export_ossie(model: SemanticModelFile) -> dict[str, Any]:
    """Return a dict that validates against the Ossie 0.3 core spec."""
    ext: dict[str, Any] = {_MARK: 1, "domain": model.domain}
    _put(ext, "owner", model.owner)
    doc: dict[str, Any] = {"version": OSSIE_VERSION, "name": model.name}
    _put(doc, "description", model.description)
    if model.ai_context is not None:
        doc["ai_context"] = _dump(model.ai_context)
    ds_ext: dict[str, Any] = {}
    doc["datasets"] = [_export_dataset(d, ds_ext) for d in model.datasets]
    _put(ext, "datasets", ds_ext)
    if model.relationships:
        doc["relationships"] = [_dump(r) for r in model.relationships]
    metric_ext: dict[str, Any] = {}
    if model.metrics:
        doc["metrics"] = [_export_metric(m, model, metric_ext) for m in model.metrics]
    _put(ext, "metrics", metric_ext)
    doc["nonportable_extensions"] = [
        *(_dump(e) for e in model.nonportable_extensions),
        {"vendor_name": WARDED_VENDOR, "data": ext},
    ]
    return doc


def _export_dataset(d: DatasetDef, ds_ext: dict[str, Any]) -> dict[str, Any]:
    x: dict[str, Any] = {}
    out: dict[str, Any] = {"name": d.name}
    if isinstance(d.source, str):
        out["source"] = {"kind": "table", "identifier": list(split_path(d.source))}
        x["source"] = d.source
    else:
        out["source"] = _dump(d.source)
    _put(out, "primary_key", list(d.primary_key))
    _put(out, "unique_keys", [list(k) for k in d.unique_keys])
    _put(out, "description", d.description)
    if d.ai_context is not None:
        out["ai_context"] = _dump(d.ai_context)
    fields_ext: dict[str, Any] = {}
    out["fields"] = [_export_field(f, fields_ext) for f in d.fields]
    if not out["fields"]:
        del out["fields"]
    _put(x, "fields", fields_ext)
    both = [*d.measures, *d.metrics]
    _put(x, "measures", [m.name for m in d.measures])
    _put(x, "additive", {m.name: m.additive for m in both if m.additive is not None})
    _put(out, "metrics", [{k: v for k, v in _dump(m).items() if k != "additive"} for m in both])
    _put(x, "default_time_dimension", d.default_time_dimension)
    _put(out, "nonportable_extensions", [_dump(e) for e in d.nonportable_extensions])
    if x:
        ds_ext[d.name] = x
    return out


def _export_field(f: FieldDef, fields_ext: dict[str, Any]) -> dict[str, Any]:
    x: dict[str, Any] = {}
    out: dict[str, Any] = {"name": f.name}
    if f.expression is None:
        out["expression"] = {"sql": f.name}
        x["implicit_expression"] = True
    else:
        out["expression"] = _dump(f.expression)
    if f.dimension is not None:
        dim: dict[str, Any] = {}
        if f.dimension.is_time is not None:
            dim["is_time"] = f.dimension.is_time
        out["dimension"] = dim
        if f.dimension.time_grains is not None:
            x["time_grains"] = [g.value for g in f.dimension.time_grains]
    for key in ("label", "display_name", "description"):
        _put(out, key, getattr(f, key))
    if f.datatype is not None:
        out["datatype"] = f.datatype.value
    if f.ai_context is not None:
        out["ai_context"] = _dump(f.ai_context)
    if f.extended_metadata is not None:
        out["extended_metadata"] = _dump(f.extended_metadata)
    _put(x, "tags", list(f.tags))
    _put(out, "nonportable_extensions", [_dump(e) for e in f.nonportable_extensions])
    if x:
        fields_ext[f.name] = x
    return out


def _export_metric(
    m: MetricDef, model: SemanticModelFile, metric_ext: dict[str, Any]
) -> dict[str, Any]:
    x: dict[str, Any] = {}
    if m.type is not None:
        x["type"] = m.type
    out: dict[str, Any] = {"name": m.name}
    t = m.resolved_type
    if t == "simple":
        assert m.measure is not None
        x["measure"] = m.measure
        _put(x, "filter", m.filter)
        out["expression"] = {"sql": _simple_sql(m, model)}
    elif t == "ratio":
        x["numerator"], x["denominator"] = m.numerator, m.denominator
        out["expression"] = {"sql": f"CAST({m.numerator} AS DOUBLE) / NULLIF({m.denominator}, 0)"}
    else:
        assert m.expression is not None
        out["expression"] = _dump(m.expression)
        x["derived"] = True
    _put(x, "time_dimension", m.time_dimension)
    for key in ("display_name", "description"):
        _put(out, key, getattr(m, key))
    if m.datatype is not None:
        out["datatype"] = m.datatype.value
    if m.ai_context is not None:
        out["ai_context"] = _dump(m.ai_context)
    if m.extended_metadata is not None:
        out["extended_metadata"] = _dump(m.extended_metadata)
    _put(out, "nonportable_extensions", [_dump(e) for e in m.nonportable_extensions])
    metric_ext[m.name] = x
    return out


def _simple_sql(m: MetricDef, model: SemanticModelFile) -> str:
    """``AGG(dataset.measure)``, with the metric filter folded into a CASE."""
    assert m.measure is not None
    ds_name, _, measure = m.measure.partition(".")
    agg = "SUM"
    for d in model.datasets:
        if d.name == ds_name:
            for md in [*d.measures, *d.metrics]:
                if md.name == measure and md.expression.sql:
                    try:
                        tree = sqlglot.parse_one(md.expression.sql, dialect=CANONICAL_DIALECT)
                    except ParseError:
                        break
                    if isinstance(tree, exp.Max):
                        agg = "MAX"
                    elif isinstance(tree, exp.Min):
                        agg = "MIN"
    arg = m.measure if m.filter is None else f"CASE WHEN {m.filter} THEN {m.measure} END"
    return f"{agg}({arg})"


# =========================================================================== import


def _invalid(msg: str, loc: str = "") -> WardedError:
    return WardedError(
        ErrorCode.CONFIG_INVALID,
        f"Ossie document: {loc + ': ' if loc else ''}{msg}",
        details={"errors": [{"file": "<ossie>", "loc": loc, "msg": msg}]},
    )


def import_ossie(document: dict[str, Any]) -> SemanticModelFile:
    """Convert an Ossie document (optionally carrying warded extensions) to a model file."""
    if not isinstance(document, dict):
        raise _invalid("expected a mapping")
    if "semantic_model" in document:
        raise _invalid("wrapped documents are not supported; pass one flat model", "semantic_model")
    version = str(document.get("version", ""))
    if not version.startswith("0.3"):
        raise _invalid(f"unsupported Ossie version {version!r} (need 0.3.x)", "version")
    exts = list(document.get("nonportable_extensions") or [])
    warded: dict[str, Any] | None = None
    keep: list[Any] = []
    for e in exts:
        if (
            isinstance(e, dict)
            and e.get("vendor_name") == WARDED_VENDOR
            and isinstance(e.get("data"), dict)
            and _MARK in e["data"]
        ):
            warded = e["data"]
        else:
            keep.append(e)
    data: dict[str, Any] = {"version": 1, "name": document.get("name")}
    for key in ("description", "ai_context", "relationships"):
        if key in document:
            data[key] = document[key]
    if keep:
        data["nonportable_extensions"] = keep
    if warded is not None:
        data["domain"] = warded.get("domain", "default")
        if "owner" in warded:
            data["owner"] = warded["owner"]
    ds_ext: dict[str, Any] = (warded or {}).get("datasets", {})
    metric_ext: dict[str, Any] = (warded or {}).get("metrics", {})
    datasets = [
        _import_dataset(d, ds_ext.get(str(d.get("name")), {}), i)
        for i, d in enumerate(document.get("datasets") or [])
    ]
    metrics: list[dict[str, Any]] = []
    for i, m in enumerate(document.get("metrics") or []):
        if not isinstance(m, dict):
            raise _invalid("expected a mapping", f"metrics.{i}")
        x = metric_ext.get(str(m.get("name")))
        if x is not None:
            metrics.append(_import_warded_metric(m, x))
        else:
            metrics.append(_import_plain_metric(m, datasets, i))
    data["datasets"] = datasets
    if metrics:
        data["metrics"] = metrics
    try:
        return SemanticModelFile.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first["loc"])
        raise _invalid(first["msg"], loc) from None


def _import_dataset(d: Any, x: dict[str, Any], i: int) -> dict[str, Any]:
    if not isinstance(d, dict):
        raise _invalid("expected a mapping", f"datasets.{i}")
    out = {k: v for k, v in d.items() if k not in ("fields", "metrics", "source")}
    src = d.get("source")
    if isinstance(src, dict):
        if src.get("kind") != "table":
            raise _invalid(f"unsupported source kind {src.get('kind')!r}", f"datasets.{i}.source")
        out["source"] = x.get("source", src)
    else:
        out["source"] = src
    fx: dict[str, Any] = x.get("fields", {})
    out["fields"] = [
        _import_field(f, fx.get(str(f.get("name")), {})) for f in d.get("fields") or []
    ]
    measure_names = set(x.get("measures", []))
    additive: dict[str, Any] = x.get("additive", {})
    measures: list[dict[str, Any]] = []
    ds_metrics: list[dict[str, Any]] = []
    for m in d.get("metrics") or []:
        item = dict(m)
        if item.get("name") in additive:
            item["additive"] = additive[item["name"]]
        (measures if item.get("name") in measure_names else ds_metrics).append(item)
    if measures:
        out["measures"] = measures
    if ds_metrics:
        out["metrics"] = ds_metrics
    if "default_time_dimension" in x:
        out["default_time_dimension"] = x["default_time_dimension"]
    return out


def _import_field(f: dict[str, Any], x: dict[str, Any]) -> dict[str, Any]:
    out = dict(f)
    if x.get("implicit_expression"):
        out.pop("expression", None)
    if "time_grains" in x:
        dim = dict(out.get("dimension") or {})
        dim["time_grains"] = x["time_grains"]
        out["dimension"] = dim
    if "tags" in x:
        out["tags"] = x["tags"]
    return out


def _import_warded_metric(m: dict[str, Any], x: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in m.items() if k != "expression"}
    for key in ("type", "measure", "filter", "numerator", "denominator", "time_dimension"):
        if key in x:
            out[key] = x[key]
    if x.get("derived"):
        out["expression"] = m.get("expression")
    return out


def _import_plain_metric(
    m: dict[str, Any], datasets: list[dict[str, Any]], i: int
) -> dict[str, Any]:
    """A plain Ossie metric: ``AGG(dataset.measure)`` or a single aggregate over
    ``dataset.field`` becomes a simple metric (adding a measure when needed); arithmetic
    over metric names becomes a derived metric."""
    loc = f"metrics.{i}.expression"
    out = {k: v for k, v in m.items() if k != "expression"}
    expr = m.get("expression")
    sql = expr.get("sql") if isinstance(expr, dict) else expr
    if not isinstance(sql, str):
        raise _invalid("needs a portable 'sql' expression", loc)
    try:
        tree = sqlglot.parse_one(sql, dialect=CANONICAL_DIALECT)
    except ParseError as exc:
        raise _invalid(f"does not parse: {exc}", loc) from None
    aggs = list(tree.find_all(exp.AggFunc))
    if not aggs:
        out["type"] = "derived"
        out["expression"] = expr
        return out
    if len(aggs) != 1 or aggs[0] is not tree:
        raise _invalid("only a single aggregate or arithmetic over metrics is supported", loc)
    tables = {c.table for c in tree.find_all(exp.Column)}
    if len(tables) != 1 or "" in tables:
        raise _invalid("the aggregate must read 'dataset.field' columns of one dataset", loc)
    ds_name = tables.pop()
    ds = next((d for d in datasets if d.get("name") == ds_name), None)
    if ds is None:
        raise _invalid(f"unknown dataset {ds_name!r}", loc)
    existing = {str(x.get("name")) for x in [*ds.get("measures", []), *ds.get("metrics", [])]}
    inner = tree.this
    if isinstance(inner, exp.Column) and inner.name in existing:
        out["measure"] = f"{ds_name}.{inner.name}"
        return out
    unqualified = tree.copy()
    for c in unqualified.find_all(exp.Column):
        c.set("table", None)
    name = f"{m.get('name')}_measure"
    ds.setdefault("measures", []).append(
        {"name": name, "expression": {"sql": unqualified.sql(dialect=CANONICAL_DIALECT)}}
    )
    out["measure"] = f"{ds_name}.{name}"
    return out
