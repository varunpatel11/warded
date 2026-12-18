"""Typer CLI: ``warded``. Owner: WP-6.

Every data command goes through ``Warded.call`` with ``Credentials(surface=CLI,
local_subject=--as)``, exactly like MCP and REST. ``--as`` works only when the project
sets ``identity.allow_local: true`` and is audited as ``local``. Without ``--as`` the
CLI sends the bearer token in ``WARDED_TOKEN``, if set.

Exit codes: 0 ok; 1 caller error (denied, invalid, not found) or a failed eval gate;
2 usage error; 3 configuration invalid; 4 source unavailable or timeout; 70 internal.

Logs go to stderr, which is the operator's console here and in MCP stdio mode. By
default they carry error ids and classes, never backend error text or tracebacks (both
can quote data values the caller may not read); ``--debug`` adds them.
"""

# Typer reads annotations at runtime: no ``from __future__ import annotations`` here.

import csv
import json
import logging
import os
import re
import sys
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
import yaml
from pydantic import BaseModel

from warded.config.loader import load_project, load_yaml_model
from warded.config.models import SemanticModelFile
from warded.context import Credentials
from warded.contracts import (
    ListNamespaceResponse,
    RelationDescription,
)
from warded.errors import ErrorCode, ErrorFamily, WardedError
from warded.results import QueryResult
from warded.service import Warded
from warded.types import RelationKind, Surface, TimeGrain

__all__ = ["app", "main"]

EXIT_CALLER = 1
EXIT_USAGE = 2
EXIT_CONFIG = 3
EXIT_UNAVAILABLE = 4
EXIT_INTERNAL = 70

app = typer.Typer(
    name="warded",
    help="A governed semantic layer for AI agents. Run 'warded serve mcp' for agents.",
    no_args_is_help=True,
    add_completion=False,
)
explain_app = typer.Typer(
    help="Show how a query would run, without running it.", no_args_is_help=True
)
serve_app = typer.Typer(help="Run the MCP or REST server.", no_args_is_help=True)
models_app = typer.Typer(
    help="Import and export semantic models (Apache Ossie).", no_args_is_help=True
)
eval_app = typer.Typer(help="Run evaluation suites.", no_args_is_help=True)
app.add_typer(explain_app, name="explain")
app.add_typer(serve_app, name="serve")
app.add_typer(models_app, name="models")
app.add_typer(eval_app, name="eval")


class OutputFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    CSV = "csv"


class Transport(StrEnum):
    STDIO = "stdio"
    HTTP = "http"


@dataclass
class CliState:
    config: Path
    as_subject: str | None
    role: str | None
    output: OutputFormat


def _state(ctx: typer.Context) -> CliState:
    state = ctx.obj
    if not isinstance(state, CliState):
        raise typer.BadParameter("internal: CLI state missing")
    return state


# --------------------------------------------------------------------------- plumbing


def exit_code_for(error: WardedError) -> int:
    """Map an error to the CLI exit code (see the module docstring)."""
    if error.family is ErrorFamily.CONFIG:
        return EXIT_CONFIG
    if error.family is ErrorFamily.INTERNAL:
        return EXIT_INTERNAL
    if error.family is ErrorFamily.UNAVAILABLE or error.code is ErrorCode.TIMEOUT:
        return EXIT_UNAVAILABLE
    return EXIT_CALLER


def _fail(error: WardedError) -> NoReturn:
    detail = error.to_detail()
    typer.echo(f"error {detail.code} ({detail.family}): {detail.message}", err=True)
    if detail.hint:
        typer.echo(f"hint: {detail.hint}", err=True)
    if detail.candidates:
        typer.echo("candidates: " + ", ".join(detail.candidates), err=True)
    errors = detail.details.get("errors")
    if isinstance(errors, list):
        for item in errors[:20]:
            typer.echo(f"  - {json.dumps(item, ensure_ascii=False)}", err=True)
    if detail.query_id:
        typer.echo(f"query_id: {detail.query_id}", err=True)
    raise typer.Exit(exit_code_for(error))


def _usage(message: str) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(EXIT_USAGE)


@contextmanager
def _open(state: CliState) -> Iterator[Warded]:
    try:
        warded = Warded.from_project(state.config)
    except WardedError as exc:
        _fail(exc)
    try:
        yield warded
    finally:
        warded.close()


def _credentials(state: CliState) -> Credentials:
    if state.as_subject is not None:
        return Credentials(surface=Surface.CLI, local_subject=state.as_subject)
    return Credentials(surface=Surface.CLI, bearer_token=os.environ.get("WARDED_TOKEN") or None)


def _call(ctx: typer.Context, tool: str, arguments: dict[str, Any]) -> None:
    state = _state(ctx)
    args = {k: v for k, v in arguments.items() if v is not None}
    if state.role is not None:
        args["role"] = state.role
    with _open(state) as warded:
        try:
            result = warded.call(tool, _credentials(state), args)
        except WardedError as exc:
            _fail(exc)
    _render(state.output, result)


def _cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    cells = [[_cell(v) for v in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in cells:
        for i, value in enumerate(row):
            widths[i] = min(max(widths[i], len(value)), 60)

    def line(values: Sequence[str]) -> str:
        return "  ".join(v[:60].ljust(widths[i]) for i, v in enumerate(values)).rstrip()

    out = [line(headers), line(["-" * w for w in widths])]
    out.extend(line(row) for row in cells)
    return "\n".join(out)


def _render(output: OutputFormat, result: BaseModel) -> None:
    if output is OutputFormat.JSON:
        typer.echo(result.model_dump_json(indent=2))
        return
    if output is OutputFormat.CSV and isinstance(result, QueryResult):
        writer = csv.writer(sys.stdout)
        writer.writerow([c.name for c in result.columns])
        writer.writerows([[_cell(v) for v in row] for row in result.rows])
        return
    if isinstance(result, QueryResult):
        typer.echo(_table([c.name for c in result.columns], result.rows))
        _render_footer(result)
        return
    if isinstance(result, ListNamespaceResponse):
        rows = [
            [e.name, e.node_type.value, e.kind.value if e.kind else "", e.queryable, e.description]
            for e in result.entries
        ]
        typer.echo(_table(["name", "type", "kind", "queryable", "description"], rows))
        shown = len(result.entries)
        if result.total > shown:
            typer.echo(f"({shown} of {result.total} shown)")
        return
    if isinstance(result, RelationDescription):
        typer.echo(f"{result.address} ({result.kind.value}, queryable: {_cell(result.queryable)})")
        if result.description:
            typer.echo(result.description)
        if result.columns:
            rows = [
                [c.name, c.type.value, c.access, c.mask or "", c.description]
                for c in result.columns
            ]
            typer.echo(_table(["column", "type", "access", "mask", "description"], rows))
        if result.metric is not None:
            typer.echo(yaml.safe_dump(result.metric.model_dump(mode="json"), sort_keys=False))
        if result.hidden_column_count:
            typer.echo(f"{result.hidden_column_count} column(s) hidden by policy")
        if result.row_filtered:
            typer.echo("rows are filtered by a row rule for your role")
        return
    typer.echo(yaml.safe_dump(result.model_dump(mode="json"), sort_keys=False, allow_unicode=True))


def _render_footer(result: QueryResult) -> None:
    notes = [f"{result.page.returned} row(s)"]
    a = result.annotations
    if a.truncated:
        notes.append(f"TRUNCATED at max_rows={a.max_rows}")
    if a.filtered:
        notes.append("filtered by " + ", ".join(a.row_rules_applied))
    if a.masked_columns:
        notes.append("masked: " + ", ".join(a.masked_columns))
    if a.federated:
        notes.append("federated across " + ", ".join(a.sources))
    if a.cached:
        notes.append("cached")
    typer.echo("(" + "; ".join(notes) + ")")
    for warning in a.warnings:
        typer.echo(f"warning: {warning}")
    if result.page.next_cursor:
        typer.echo(f"more rows: --cursor {result.page.next_cursor}")


_FILTER = re.compile(
    r"^\s*(?P<field>[^\s]+)\s+(?P<op>is_not_null|is_null|not_like|not_in|between|like|in|>=|<=|!=|=|<|>)"
    r"(?:\s+(?P<value>.*))?$",
    re.IGNORECASE,
)


def _scalar(text: str) -> Any:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    try:
        value = json.loads(text)
    except ValueError:
        return text
    return value if isinstance(value, (int, float, bool)) else text


def parse_filter(text: str) -> dict[str, Any]:
    """``'customers.region = EMEA'`` -> ``{"field": ..., "op": "=", "value": "EMEA"}``.
    Lists (``in``, ``not_in``) are comma-separated; ``between`` takes ``low,high``."""
    match = _FILTER.match(text)
    if match is None:
        raise typer.BadParameter(f"cannot parse filter {text!r}; use 'field op value'")
    op = match["op"].lower()
    raw = match["value"]
    out: dict[str, Any] = {"field": match["field"], "op": op}
    if op in ("is_null", "is_not_null"):
        return out
    if raw is None:
        raise typer.BadParameter(f"filter {text!r} needs a value")
    if op in ("in", "not_in", "between"):
        parts = (
            re.split(r",|\s+and\s+", raw, flags=re.IGNORECASE)
            if op == "between"
            else raw.split(",")
        )
        out["value"] = [_scalar(p) for p in parts if p.strip()]
    else:
        out["value"] = _scalar(raw)
    return out


def _order(items: list[str] | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in items or []:
        field, _, direction = item.partition(":")
        out.append({"field": field, "direction": (direction or "asc").lower()})
    return out


def _semantic_spec(
    metric: list[str],
    dim: list[str] | None,
    filter_: list[str] | None,
    grain: TimeGrain | None,
    order: list[str] | None,
    limit: int | None,
) -> dict[str, Any]:
    spec: dict[str, Any] = {"metrics": metric, "dimensions": dim or []}
    if filter_:
        spec["filters"] = [parse_filter(f) for f in filter_]
    if grain is not None:
        spec["time_grain"] = grain.value
    if order:
        spec["order_by"] = _order(order)
    if limit is not None:
        spec["limit"] = limit
    return spec


# --------------------------------------------------------------------------- commands


@app.callback()
def root(
    ctx: typer.Context,
    config: Annotated[
        Path, typer.Option("--config", "-c", envvar="WARDED_CONFIG", help="Path to warded.yaml.")
    ] = Path("warded.yaml"),
    as_subject: Annotated[
        str | None,
        typer.Option(
            "--as", envvar="WARDED_AS", help="Local identity (needs identity.allow_local)."
        ),
    ] = None,
    role: Annotated[str | None, typer.Option(help="One of your roles to act as.")] = None,
    output: Annotated[OutputFormat, typer.Option("--output", "-o")] = OutputFormat.TABLE,
    debug: Annotated[
        bool,
        typer.Option(
            "--debug",
            help="Also log backend error text and internal tracebacks to stderr. They can"
            " quote data values the caller may not read: use only on your own console.",
        ),
    ] = False,
) -> None:
    if debug:
        _debug_logging()
    ctx.obj = CliState(config=config, as_subject=as_subject, role=role, output=output)


def _debug_logging() -> None:
    """Send every ``warded`` log record, DEBUG included, to stderr."""
    handler = logging.StreamHandler()  # stderr
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    log = logging.getLogger("warded")
    log.addHandler(handler)
    log.setLevel(logging.DEBUG)
    log.propagate = False


@app.command()
def check(
    ctx: typer.Context,
    offline: Annotated[bool, typer.Option(help="Validate files only; do not connect.")] = False,
) -> None:
    """Validate the config, introspect sources and lint policies."""
    state = _state(ctx)
    if offline:
        try:
            loaded = load_project(state.config)
        except WardedError as exc:
            _fail(exc)
        typer.echo(f"config ok: {loaded.project.name} ({loaded.version})")
        return
    with _open(state) as warded:
        health = warded.health()
        findings = list(warded.lint())
    for finding in findings:
        typer.echo(f"{finding.severity:7} {finding.code}: {finding.message} [{finding.where}]")
    sources = health.get("sources")
    down: list[str] = []
    if isinstance(sources, dict):
        for name, status in sources.items():
            typer.echo(f"source {name}: {status}")
            if status != "ok":
                down.append(name)
    if any(f.severity == "error" for f in findings):
        raise typer.Exit(EXIT_CONFIG)
    if down:
        typer.echo("unavailable: " + ", ".join(down), err=True)
        raise typer.Exit(EXIT_UNAVAILABLE)
    typer.echo(f"check ok ({health.get('config_version')})")


@app.command()
def whoami(ctx: typer.Context) -> None:
    """Show your subject, roles and attributes."""
    _call(ctx, "whoami", {})


@app.command("ls")
def list_namespace(
    ctx: typer.Context,
    path: Annotated[str, typer.Argument(help="'' for sources, then source.catalog...")] = "",
    kind: Annotated[RelationKind | None, typer.Option()] = None,
    search: Annotated[str | None, typer.Option()] = None,
) -> None:
    """List the children of a namespace node."""
    _call(
        ctx,
        "list_namespace",
        {"path": path, "kind": kind.value if kind else None, "search": search, "page_size": 500},
    )


@app.command()
def describe(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument(help="Address or unambiguous short name.")],
    detailed: Annotated[bool, typer.Option()] = False,
) -> None:
    """Describe a table, view, model or metric."""
    _call(ctx, "describe_relation", {"name": name, "detail": "detailed" if detailed else None})


@app.command()
def search(
    ctx: typer.Context,
    query: Annotated[str, typer.Argument()],
    limit: Annotated[int, typer.Option(min=1, max=50)] = 10,
) -> None:
    """Search model and catalog descriptions (BM25)."""
    _call(ctx, "search_glossary", {"query": query, "limit": limit})


@app.command()
def sql(
    ctx: typer.Context,
    query: Annotated[str, typer.Argument(help="One SELECT statement.")],
    source: Annotated[str | None, typer.Option(help="Pin to one source and its dialect.")] = None,
    page_size: Annotated[int | None, typer.Option(min=1, max=1000)] = None,
    cursor: Annotated[str | None, typer.Option()] = None,
) -> None:
    """Run guarded SQL."""
    _call(
        ctx,
        "query_sql",
        {"sql": query, "source": source, "page_size": page_size, "cursor": cursor},
    )


@app.command()
def semantic(
    ctx: typer.Context,
    metric: Annotated[list[str], typer.Option("--metric", "-m", help="Repeat for more.")],
    dim: Annotated[list[str] | None, typer.Option("--dim", "-d", help="dataset.field")] = None,
    filter_: Annotated[
        list[str] | None,
        typer.Option("--filter", "-f", help="'field op value', e.g. 'customers.region = EMEA'"),
    ] = None,
    grain: Annotated[TimeGrain | None, typer.Option()] = None,
    order: Annotated[list[str] | None, typer.Option(help="'field' or 'field:desc'")] = None,
    limit: Annotated[int | None, typer.Option(min=1)] = None,
) -> None:
    """Run a semantic query."""
    _call(ctx, "query_semantic", _semantic_spec(metric, dim, filter_, grain, order, limit))


@explain_app.command("sql")
def explain_sql(
    ctx: typer.Context,
    query: Annotated[str, typer.Argument()],
    source: Annotated[str | None, typer.Option()] = None,
) -> None:
    """Explain guarded SQL: fragments, policies, lineage."""
    _call(ctx, "explain_query", {"sql": query, "source": source})


@explain_app.command("semantic")
def explain_semantic(
    ctx: typer.Context,
    metric: Annotated[list[str], typer.Option("--metric", "-m")],
    dim: Annotated[list[str] | None, typer.Option("--dim", "-d")] = None,
    grain: Annotated[TimeGrain | None, typer.Option()] = None,
) -> None:
    """Explain a semantic query: generated SQL per source, policies, lineage."""
    spec = _semantic_spec(metric, dim, None, grain, None, None)
    _call(ctx, "explain_query", {"semantic": spec})


@app.command()
def grants(
    ctx: typer.Context,
    obj: Annotated[str | None, typer.Argument(metavar="OBJECT")] = None,
    principal: Annotated[str | None, typer.Option(help="Explain for another subject.")] = None,
) -> None:
    """Explain why you can or cannot see an object."""
    _call(ctx, "explain_grants", {"object": obj, "principal": principal})


@app.command("audit-grants")
def audit_grants(ctx: typer.Context, path: Annotated[str, typer.Argument()] = "") -> None:
    """Who can see what under a path, with risk flags (needs the audit privilege)."""
    _call(ctx, "audit_grants", {"path": path})


@serve_app.command("mcp")
def serve_mcp(
    ctx: typer.Context,
    transport: Annotated[Transport, typer.Option()] = Transport.STDIO,
    host: Annotated[str | None, typer.Option()] = None,
    port: Annotated[int | None, typer.Option()] = None,
) -> None:
    """Serve the MCP tools over stdio (local identity) or Streamable HTTP (bearer tokens)."""
    # imported here so the MCP SDK stays out of plain CLI calls
    from warded.surfaces import mcp_server

    state = _state(ctx)
    if transport is Transport.STDIO and state.as_subject is None:
        _usage("'serve mcp' over stdio needs --as SUBJECT (and identity.allow_local)")
    with _open(state) as warded:
        server = warded.config.project.server
        if transport is Transport.STDIO:
            if warded.config.project.audit.sink == "stdout":
                _usage("audit.sink 'stdout' would corrupt the stdio transport; use jsonl")
            mcp_server.run_stdio(warded, local_subject=state.as_subject or "")
        else:
            mcp_server.run_http(
                warded, host=host or server.host, port=port or server.port, path=server.mcp_path
            )


@serve_app.command("rest")
def serve_rest(
    ctx: typer.Context,
    host: Annotated[str | None, typer.Option()] = None,
    port: Annotated[int | None, typer.Option()] = None,
) -> None:
    """Serve the REST API."""
    from warded.surfaces import rest, serving  # FastAPI stays out of plain CLI calls

    with _open(_state(ctx)) as warded:
        server = warded.config.project.server
        serving.serve(
            rest.create_app(warded),
            host=host or server.host,
            port=port or server.port,
            server=server,
            log_level="info",
        )


def _write(text: str, out: Path | None) -> None:
    if out is None:
        typer.echo(text.rstrip("\n"))
    else:
        out.write_text(text, encoding="utf-8")


def _dump(data: Any, out: Path | None) -> str:
    if out is not None and out.suffix.lower() == ".json":
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


@models_app.command("export")
def models_export(
    model_file: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    out: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Write a model file as an Apache Ossie 0.3 document."""
    from warded.semantic.ossie import export_ossie

    try:
        model = load_yaml_model(model_file, SemanticModelFile)
        document = export_ossie(model)
    except WardedError as exc:
        _fail(exc)
    _write(_dump(document, out), out)


@models_app.command("import")
def models_import(
    ossie_file: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    out: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Convert an Apache Ossie document into a warded model file."""
    from warded.semantic.ossie import import_ossie

    try:
        document = yaml.safe_load(ossie_file.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        _usage(f"{ossie_file}: not JSON or YAML ({exc})")
    if not isinstance(document, dict):
        _usage(f"{ossie_file}: expected an object at top level")
    try:
        model = import_ossie(document)
    except WardedError as exc:
        _fail(exc)
    data = model.model_dump(mode="json", by_alias=True, exclude_defaults=True)
    _write(_dump(data, out), out)


@eval_app.command("semantic")
def eval_semantic(
    ctx: typer.Context,
    cases: Annotated[Path, typer.Option()] = Path("demo/expected/semantic_cases.yaml"),
) -> None:
    """Run the semantic correctness suite against the project."""
    from warded.evals.semantic import run_semantic_cases

    with _open(_state(ctx)) as warded:
        report = run_semantic_cases(warded, cases)
    typer.echo(report.to_markdown())
    if report.failed:
        raise typer.Exit(EXIT_CALLER)


@eval_app.command("governance")
def eval_governance(
    ctx: typer.Context,
    corpus: Annotated[Path, typer.Option()] = Path("evals/governance/attacks.yaml"),
    report: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Run the governance attack corpus against the project."""
    from warded.evals.governance import run_attack_corpus

    with _open(_state(ctx)) as warded, tempfile.TemporaryDirectory() as work:
        result = run_attack_corpus(warded, corpus, work_dir=Path(work))
    markdown = result.to_markdown()
    if report is not None:
        report.write_text(markdown, encoding="utf-8")
    typer.echo(markdown)
    if result.failed:  # leaks, over-blocks and wrong families are all failures
        raise typer.Exit(EXIT_CALLER)


def main() -> None:
    """Console entry point."""
    app()
