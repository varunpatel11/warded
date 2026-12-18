"""``ExecutorImpl``. Owner: WP-5.

- Single ``final`` fragment: ``connector.execute(sql, max_rows=page_size, ...)``; the
  connector's probe row sets ``has_more``; ``truncated`` is true when the page ends at
  ``max_rows`` and the probe row exists.
- Cross-source: run fragments in parallel (bounded thread pool), each with
  ``max_rows=row_cap`` (overflow -> FRAGMENT_TOO_LARGE naming the fragment and its
  source), load them into a fresh ``FederationEngine``, run ``remainder_sql``.
- Timeouts: each statement gets ``min(statement timeout, plan.page.statement_timeout_s,
  ctx.remaining_s())``; the page's value is the caller's role limit, when narrower.
- Cache (optional): key ``sha256(source | fragment sql | config version)``; only
  fragment results are cached; identity and authorization are never cached. Different
  roles produce different governed SQL, hence different keys.
- Value sizes: every value fetched from a source or the federation engine must fit
  ``limits.max_value_bytes`` (RESULT_TOO_LARGE otherwise), so an oversized value is never
  loaded into the federation engine, cached or shaped. This is a backstop behind the
  guard's static bound (``warded.sql.sizes``): it stops a value leaving a backend, not
  the backend building it. SQLite enforces the same limit itself (SQLITE_LIMIT_LENGTH).

The page size of a final fragment is ``fragment.row_cap`` (the planner sets it from
``warded.plan.paging.page_take``); ``has_more`` and ``truncated`` come from
``page_flags``. SOURCE_UNAVAILABLE is retried (bounded, jittered) because every
statement is an idempotent read.
"""

from __future__ import annotations

import hashlib
import random
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import FIRST_EXCEPTION, Future, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Final

from pydantic import JsonValue

from warded.config.models import FederationConfig, LimitsConfig
from warded.context import CallContext
from warded.errors import ErrorCode, WardedError
from warded.exec.federation import FederationEngine
from warded.interfaces import Connector, ResultCache
from warded.ir import FetchResult, Fragment, FragmentStats, PageSpec, Plan, RawColumn, RawResult
from warded.plan.paging import page_flags, page_take
from warded.types import DataType

__all__ = ["ExecutorImpl", "check_value_sizes", "value_bytes"]

_MAX_PARALLEL_FRAGMENTS: Final = 4
_UNAVAILABLE_RETRIES: Final = 2
_RETRY_BASE_S: Final = 0.05
_SCALAR_BYTES: Final = 16  # numbers, dates and other fixed-size values


class _Outcome:
    __slots__ = ("age", "cached", "fragment", "result")

    def __init__(
        self, fragment: Fragment, result: FetchResult, *, cached: bool, age: float | None
    ) -> None:
        self.fragment = fragment
        self.result = result
        self.cached = cached
        self.age = age

    def stats(self) -> FragmentStats:
        return FragmentStats(
            fragment_id=self.fragment.fragment_id,
            source=self.fragment.source,
            rows=len(self.result.rows),
            elapsed_ms=self.result.elapsed_ms,
            cached=self.cached,
            cache_age_s=self.age,
        )


class ExecutorImpl:
    """Implements ``warded.interfaces.Executor``."""

    def __init__(
        self,
        connectors: Mapping[str, Connector],
        *,
        limits: LimitsConfig,
        federation: FederationConfig,
        cache: ResultCache | None = None,
        config_version: str = "",
        spill_dir: Path | None = None,
    ) -> None:
        self._connectors = dict(connectors)
        self._limits = limits
        self._federation = federation
        self._cache = cache
        self._config_version = config_version
        self._spill_dir = spill_dir  # a sandbox worker's own directory, or no spilling

    # ------------------------------------------------------------------ public

    def execute(self, plan: Plan, ctx: CallContext) -> RawResult:
        if plan.remainder_sql is None:
            finals = [f for f in plan.fragments if f.final]
            if len(plan.fragments) != 1 or len(finals) != 1:
                raise WardedError(ErrorCode.INTERNAL_ERROR, "plan has no single final fragment")
            return self._execute_single(plan, finals[0], ctx)
        if any(f.final for f in plan.fragments):
            raise WardedError(ErrorCode.INTERNAL_ERROR, "federated plan has a final fragment")
        return self._execute_federated(plan, plan.remainder_sql, ctx)

    # ------------------------------------------------------------------ single source

    def _execute_single(self, plan: Plan, fragment: Fragment, ctx: CallContext) -> RawResult:
        outcome = self._fetch(fragment, ctx, max_rows=fragment.row_cap, page=plan.page)
        result = outcome.result
        has_more, truncated = page_flags(
            plan.page, returned=len(result.rows), overflow=result.overflow
        )
        return RawResult(
            columns=result.columns,
            rows=list(result.rows),
            has_more=has_more,
            truncated=truncated,
            cached=outcome.cached,
            cache_age_s=outcome.age,
            stats=(outcome.stats(),),
        )

    # ------------------------------------------------------------------ cross source

    def _execute_federated(self, plan: Plan, remainder_sql: str, ctx: CallContext) -> RawResult:
        outcomes = self._fetch_all(plan.fragments, ctx, plan.page)
        for outcome in outcomes:
            if outcome.result.overflow:
                frag = outcome.fragment
                raise WardedError(
                    ErrorCode.FRAGMENT_TOO_LARGE,
                    f"Fragment {frag.fragment_id} from source {frag.source!r} returned more"
                    f" than {frag.row_cap} rows (fragment_max_rows).",
                    details={
                        "fragment": frag.fragment_id,
                        "source": frag.source,
                        "row_cap": frag.row_cap,
                        "scans": list(frag.scan_ids),
                    },
                )
        take = page_take(plan.page)
        with FederationEngine(
            self._federation, spill_dir=self._spill_dir, max_spill_mb=self._limits.max_spill_mb
        ) as engine:
            for outcome in outcomes:
                frag = outcome.fragment
                engine.load(frag.fragment_id, _typed_columns(plan, outcome), outcome.result.rows)
            result = engine.run(
                remainder_sql, max_rows=take, timeout_s=self._timeout(ctx, plan.page)
            )
        check_value_sizes(result.rows, self._limits.max_value_bytes, source="federation")
        has_more, truncated = page_flags(
            plan.page, returned=len(result.rows), overflow=result.overflow
        )
        cached_ages = [o.age for o in outcomes if o.cached and o.age is not None]
        return RawResult(
            columns=result.columns,
            rows=list(result.rows),
            has_more=has_more,
            truncated=truncated,
            cached=bool(cached_ages),
            cache_age_s=max(cached_ages) if cached_ages else None,
            stats=tuple(o.stats() for o in outcomes),
        )

    def _fetch_all(
        self, fragments: Sequence[Fragment], ctx: CallContext, page: PageSpec
    ) -> list[_Outcome]:
        if len(fragments) <= 1:
            return [self._fetch(f, ctx, max_rows=f.row_cap, page=page) for f in fragments]
        workers = min(len(fragments), _MAX_PARALLEL_FRAGMENTS, self._limits.max_concurrent_queries)
        pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="warded-fragment")
        try:
            futures: list[Future[_Outcome]] = [
                pool.submit(self._fetch, f, ctx, max_rows=f.row_cap, page=page) for f in fragments
            ]
            done, _ = wait(futures, timeout=ctx.remaining_s() + 1.0, return_when=FIRST_EXCEPTION)
            for future in futures:  # first failure in plan order wins
                error = future.exception() if future in done else None
                if error is not None:
                    raise error
            if len(done) != len(futures):
                raise WardedError(ErrorCode.TIMEOUT, details={"stage": "fragments"})
            return [f.result() for f in futures]
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------ one fragment

    def _cache_key(self, fragment: Fragment, max_rows: int) -> str:
        material = "|".join(
            (fragment.source, fragment.dialect, fragment.sql, self._config_version, str(max_rows))
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def _fetch(
        self, fragment: Fragment, ctx: CallContext, *, max_rows: int, page: PageSpec
    ) -> _Outcome:
        key = self._cache_key(fragment, max_rows) if self._cache is not None else None
        if self._cache is not None and key is not None:
            hit = self._cache.get(key)
            if hit is not None:
                return _Outcome(fragment, hit[0], cached=True, age=hit[1])
        connector = self._connectors.get(fragment.source)
        if connector is None:
            raise WardedError(
                ErrorCode.SOURCE_UNAVAILABLE,
                f"Source {fragment.source!r} has no open connection.",
                details={"source": fragment.source},
            )
        attempt = 0
        while True:
            timeout = self._timeout(ctx, page)
            try:
                result = connector.execute(fragment.sql, max_rows=max_rows, timeout_s=timeout)
                break
            except WardedError as exc:
                if exc.code is not ErrorCode.SOURCE_UNAVAILABLE or attempt >= _UNAVAILABLE_RETRIES:
                    raise
                attempt += 1
                pause = _RETRY_BASE_S * (2**attempt) * (0.5 + random.random())  # noqa: S311 - jitter
                if ctx.remaining_s() <= pause:
                    raise
                time.sleep(pause)
        check_value_sizes(
            result.rows,
            self._limits.max_value_bytes,
            source=fragment.source,
            fragment=fragment.fragment_id,
        )
        if self._cache is not None and key is not None:
            self._cache.put(key, result)
        return _Outcome(fragment, result, cached=False, age=None)

    def _timeout(self, ctx: CallContext, page: PageSpec) -> float:
        remaining = ctx.remaining_s()
        if remaining <= 0:
            raise WardedError(ErrorCode.TIMEOUT, "The request deadline passed.")
        limit = self._limits.statement_timeout_s
        if page.statement_timeout_s is not None:
            limit = min(limit, page.statement_timeout_s)
        return min(limit, remaining)


def _typed_columns(plan: Plan, outcome: _Outcome) -> list[tuple[RawColumn, DataType]]:
    """Column names from the plan (the names the remainder uses), types from the
    governed scan for single-scan fragments; ``Opaque`` (inferred) otherwise."""
    frag, result = outcome.fragment, outcome.result
    names = list(frag.columns) if len(frag.columns) == len(result.columns) else None
    declared: dict[str, DataType] = {}
    if len(frag.scan_ids) == 1:
        scan = plan.governed.scans.get(frag.scan_ids[0])
        if scan is not None:
            declared = {c.name.lower(): c.data_type for c in scan.policy.visible_columns}
    out: list[tuple[RawColumn, DataType]] = []
    for i, col in enumerate(result.columns):
        name = names[i] if names is not None else col.name
        dtype = declared.get(name.lower(), DataType.OPAQUE)
        out.append((RawColumn(name, col.native_type), dtype))
    if not out:
        raise WardedError(ErrorCode.INTERNAL_ERROR, f"fragment {frag.fragment_id} has no columns")
    return out


def value_bytes(value: object, limit: int) -> int:
    """Approximate size of a fetched value in bytes: exact for text and binary values,
    summed over lists, tuples and maps. Stops counting once the total passes ``limit``."""
    if isinstance(value, str):
        chars = len(value)
        if chars > limit or 4 * chars <= limit:  # UTF-8 takes 1 to 4 bytes per character
            return chars
        return len(value.encode("utf-8", "surrogatepass"))
    if isinstance(value, bytes | bytearray | memoryview):
        return len(value)
    if isinstance(value, list | tuple | set | frozenset | dict):
        items = (x for pair in value.items() for x in pair) if isinstance(value, dict) else value
        total = 0
        for item in items:
            total += value_bytes(item, limit - total) + 1
            if total > limit:
                break
        return total
    return _SCALAR_BYTES


def check_value_sizes(
    rows: Sequence[Sequence[object]], limit: int, *, source: str, fragment: str | None = None
) -> None:
    """RESULT_TOO_LARGE when a fetched value is larger than ``limit`` bytes."""
    for row in rows:
        for value in row:
            if value is None or isinstance(value, bool | int | float):
                continue
            if value_bytes(value, limit) > limit:
                details: dict[str, JsonValue] = {"source": source, "max_value_bytes": limit}
                if fragment is not None:
                    details["fragment"] = fragment
                raise WardedError(
                    ErrorCode.RESULT_TOO_LARGE,
                    f"A value read from {source!r} is larger than max_value_bytes ({limit}).",
                    hint="Select fewer or smaller values, or aggregate.",
                    details=details,
                )
