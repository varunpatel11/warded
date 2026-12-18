"""Typer CLI: ``warded``. Owner: WP-6.

Every data command goes through ``Warded.call`` with ``Credentials(surface=CLI,
local_subject=--as)``, exactly like MCP and REST. ``--as`` works only when the project
sets ``identity.allow_local: true`` and is audited as ``local``.

Exit codes: 0 ok; 1 caller error (denied, invalid, not found); 2 not implemented or
usage error; 3 configuration invalid; 4 source unavailable or timeout; 70 internal.
"""

# Typer reads annotations at runtime: no ``from __future__ import annotations`` here.

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from warded.types import RelationKind, TimeGrain

__all__ = ["app", "main"]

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
) -> None:
    ctx.obj = CliState(config=config, as_subject=as_subject, role=role, output=output)


@app.command()
def check(
    ctx: typer.Context,
    offline: Annotated[bool, typer.Option(help="Validate files only; do not connect.")] = False,
) -> None:
    """Validate the config, introspect sources and lint policies."""
    raise NotImplementedError("WP-6: warded check")


@app.command()
def whoami(ctx: typer.Context) -> None:
    """Show your subject, roles and attributes."""
    raise NotImplementedError("WP-6: warded whoami")


@app.command("ls")
def list_namespace(
    ctx: typer.Context,
    path: Annotated[str, typer.Argument(help="'' for sources, then source.catalog...")] = "",
    kind: Annotated[RelationKind | None, typer.Option()] = None,
    search: Annotated[str | None, typer.Option()] = None,
) -> None:
    """List the children of a namespace node."""
    raise NotImplementedError("WP-6: warded ls")


@app.command()
def describe(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument(help="Address or unambiguous short name.")],
    detailed: Annotated[bool, typer.Option()] = False,
) -> None:
    """Describe a table, view, model or metric."""
    raise NotImplementedError("WP-6: warded describe")


@app.command()
def search(
    ctx: typer.Context,
    query: Annotated[str, typer.Argument()],
    limit: Annotated[int, typer.Option(min=1, max=50)] = 10,
) -> None:
    """Search model and catalog descriptions (BM25)."""
    raise NotImplementedError("WP-6: warded search")


@app.command()
def sql(
    ctx: typer.Context,
    query: Annotated[str, typer.Argument(help="One SELECT statement.")],
    source: Annotated[str | None, typer.Option(help="Pin to one source and its dialect.")] = None,
    page_size: Annotated[int | None, typer.Option(min=1, max=1000)] = None,
    cursor: Annotated[str | None, typer.Option()] = None,
) -> None:
    """Run guarded SQL."""
    raise NotImplementedError("WP-6: warded sql")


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
    raise NotImplementedError("WP-6: warded semantic")


@explain_app.command("sql")
def explain_sql(
    ctx: typer.Context,
    query: Annotated[str, typer.Argument()],
    source: Annotated[str | None, typer.Option()] = None,
) -> None:
    """Explain guarded SQL: fragments, policies, lineage."""
    raise NotImplementedError("WP-6: warded explain sql")


@explain_app.command("semantic")
def explain_semantic(
    ctx: typer.Context,
    metric: Annotated[list[str], typer.Option("--metric", "-m")],
    dim: Annotated[list[str] | None, typer.Option("--dim", "-d")] = None,
    grain: Annotated[TimeGrain | None, typer.Option()] = None,
) -> None:
    """Explain a semantic query: generated SQL per source, policies, lineage."""
    raise NotImplementedError("WP-6: warded explain semantic")


@app.command()
def grants(
    ctx: typer.Context,
    obj: Annotated[str | None, typer.Argument(metavar="OBJECT")] = None,
    principal: Annotated[str | None, typer.Option(help="Explain for another subject.")] = None,
) -> None:
    """Explain why you can or cannot see an object."""
    raise NotImplementedError("WP-6: warded grants")


@app.command("audit-grants")
def audit_grants(ctx: typer.Context, path: Annotated[str, typer.Argument()] = "") -> None:
    """Who can see what under a path, with risk flags (needs the audit privilege)."""
    raise NotImplementedError("WP-6: warded audit-grants")


@serve_app.command("mcp")
def serve_mcp(
    ctx: typer.Context,
    transport: Annotated[Transport, typer.Option()] = Transport.STDIO,
    host: Annotated[str | None, typer.Option()] = None,
    port: Annotated[int | None, typer.Option()] = None,
) -> None:
    """Serve the MCP tools over stdio (local identity) or Streamable HTTP (bearer tokens)."""
    raise NotImplementedError("WP-6: warded serve mcp")


@serve_app.command("rest")
def serve_rest(
    ctx: typer.Context,
    host: Annotated[str | None, typer.Option()] = None,
    port: Annotated[int | None, typer.Option()] = None,
) -> None:
    """Serve the REST API."""
    raise NotImplementedError("WP-6: warded serve rest")


@models_app.command("export")
def models_export(
    model_file: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    out: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Write a model file as an Apache Ossie 0.3 document."""
    raise NotImplementedError("WP-3/WP-6: warded models export")


@models_app.command("import")
def models_import(
    ossie_file: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    out: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Convert an Apache Ossie document into a warded model file."""
    raise NotImplementedError("WP-3/WP-6: warded models import")


@eval_app.command("semantic")
def eval_semantic(
    ctx: typer.Context,
    cases: Annotated[Path, typer.Option()] = Path("demo/expected/semantic_cases.yaml"),
) -> None:
    """Run the semantic correctness suite against the project."""
    raise NotImplementedError("WP-7: warded eval semantic")


@eval_app.command("governance")
def eval_governance(
    ctx: typer.Context,
    corpus: Annotated[Path, typer.Option()] = Path("evals/governance/attacks.yaml"),
    report: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Run the governance attack corpus against the project."""
    raise NotImplementedError("WP-7: warded eval governance")


def main() -> None:
    """Console entry point."""
    try:
        app()
    except NotImplementedError as exc:
        typer.echo(f"warded: not implemented yet ({exc})", err=True)
        raise SystemExit(2) from None
