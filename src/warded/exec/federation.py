"""The hub-side engine for cross-source plans: an in-memory DuckDB per query. Owner: WP-5.

Configuration before any data is loaded: ``enable_external_access = false``,
``autoload_known_extensions = false``, ``memory_limit`` and ``threads`` from
``federation``, then ``lock_configuration = true``. Fragment rows are loaded as tables
named by fragment id with column types from the governed output (bulk insert; use
Arrow when ``pyarrow`` is importable). Memory exhaustion raises RESULT_TOO_LARGE; a
watchdog interrupt raises TIMEOUT. The engine is closed after every query.
"""

from __future__ import annotations

from collections.abc import Sequence

from warded.config.models import FederationConfig
from warded.ir import FetchResult, RawColumn
from warded.types import DataType

__all__ = ["FederationEngine"]


class FederationEngine:
    def __init__(self, config: FederationConfig) -> None:
        raise NotImplementedError("WP-5: FederationEngine")

    def load(
        self,
        table: str,
        columns: Sequence[tuple[RawColumn, DataType]],
        rows: Sequence[tuple[object, ...]],
    ) -> None:
        raise NotImplementedError("WP-5: FederationEngine.load")

    def run(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        raise NotImplementedError("WP-5: FederationEngine.run")

    def close(self) -> None:
        raise NotImplementedError("WP-5: FederationEngine.close")
