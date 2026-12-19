"""跨源聚合查詢：並發扇出、每源獨立時限、故障隔離、結果合併。

    tasks   = [asyncio.wait_for(adapter.search(...), timeout=2.0) for 每個來源]
    results = await asyncio.gather(*tasks, return_exceptions=True)

- 每個來源各自計時：慢的來源在自己的 2 秒到期時被取消，不會拖住其他來源；
  整體回應時間 ≈ max(各來源耗時) ≤ timeout + 少量開銷。
- ``return_exceptions=True``：任何一個來源的例外都變成「值」，不會讓整支工具崩潰；
  之後逐一分類成 ``DegradedSource``（RATE_LIMITED / TIMEOUT / UNAVAILABLE / INTERNAL_ERROR）。
- 不在這裡自動重試：時間預算只有 2 秒，對 429 重試只會加重上游負擔；
  ``retry_after_sec`` 交給呼叫的 agent 決定。
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from ..adapters.base import AdapterError, SourceAdapter
from ..schemas.common import ErrorCode, Permission, SourceName, ToolError, ToolStatus
from ..schemas.context import ContextItem, DegradedSource, SourceStat

logger = logging.getLogger(__name__)

_SOURCE_FAILURE_CODES = frozenset(
    {ErrorCode.RATE_LIMITED, ErrorCode.TIMEOUT, ErrorCode.UNAVAILABLE}
)
_RETRYABLE = _SOURCE_FAILURE_CODES


@dataclass(frozen=True, slots=True)
class FanOutResult:
    status: ToolStatus
    results: list[ContextItem]
    degraded: list[DegradedSource]
    stats: list[SourceStat]
    error: ToolError | None


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.perf_counter() - started) * 1000))


def _classify(
    source: SourceName, exc: BaseException, *, elapsed_ms: int, timeout_sec: float
) -> DegradedSource:
    if isinstance(exc, KeyboardInterrupt | SystemExit):
        raise exc
    if isinstance(exc, TimeoutError):
        return DegradedSource(
            source=source,
            error_code=ErrorCode.TIMEOUT,
            message=f"no response within {timeout_sec:g}s; the request was cancelled",
            elapsed_ms=elapsed_ms,
        )
    if isinstance(exc, AdapterError) and exc.code in _SOURCE_FAILURE_CODES:
        return DegradedSource(
            source=source,
            error_code=exc.code,  # type: ignore[arg-type]
            retry_after_sec=exc.retry_after_sec,
            message=exc.message[:500],
            elapsed_ms=elapsed_ms,
        )
    if isinstance(exc, asyncio.CancelledError):
        return DegradedSource(
            source=source,
            error_code=ErrorCode.UNAVAILABLE,
            message="the source request was cancelled",
            elapsed_ms=elapsed_ms,
        )
    # 程式錯誤或非預期的上游行為：細節只進 log，不回給呼叫端
    logger.error("source %s failed unexpectedly", source.value, exc_info=exc)
    return DegradedSource(
        source=source,
        error_code=ErrorCode.INTERNAL_ERROR,
        message="internal error",
        elapsed_ms=elapsed_ms,
    )


def _all_failed_error(degraded: Sequence[DegradedSource]) -> ToolError:
    codes = {d.error_code for d in degraded}
    code = next(iter(codes)) if len(codes) == 1 else ErrorCode.UNAVAILABLE
    waits = [d.retry_after_sec for d in degraded if d.retry_after_sec is not None]
    summary = ", ".join(f"{d.source.value} ({d.error_code.value})" for d in degraded)
    return ToolError(
        code=code,
        message=f"all requested sources failed: {summary}"[:500],
        retryable=codes <= _RETRYABLE,
        retry_after_sec=max(waits) if waits else None,
    )


async def search_sources(
    adapters: Mapping[SourceName, SourceAdapter],
    *,
    query: str,
    sources: Sequence[SourceName],
    limit_per_source: int,
    permissions: frozenset[Permission],
    timeout_sec: float,
) -> FanOutResult:
    elapsed: dict[SourceName, int] = {}

    async def timed(source: SourceName) -> list[ContextItem]:
        started = time.perf_counter()
        try:
            # 每個來源各自的時限：到期就取消這一個來源，不影響其他來源
            return await asyncio.wait_for(
                adapters[source].search(query, limit=limit_per_source, permissions=permissions),
                timeout=timeout_sec,
            )
        finally:
            elapsed[source] = _elapsed_ms(started)

    outcomes = await asyncio.gather(*(timed(s) for s in sources), return_exceptions=True)

    results: list[ContextItem] = []
    degraded: list[DegradedSource] = []
    stats: list[SourceStat] = []
    for source, outcome in zip(sources, outcomes, strict=True):
        took = elapsed.get(source, 0)
        if isinstance(outcome, BaseException):
            degraded.append(_classify(source, outcome, elapsed_ms=took, timeout_sec=timeout_sec))
            stats.append(SourceStat(source=source, ok=False, item_count=0, elapsed_ms=took))
        else:
            results.extend(outcome)
            stats.append(
                SourceStat(source=source, ok=True, item_count=len(outcome), elapsed_ms=took)
            )

    # 各來源的 score 都由同一套 matching.score 算出（0..1），可以直接合併排序
    results.sort(key=lambda item: (item.score, item.updated_at), reverse=True)

    if not degraded:
        return FanOutResult(ToolStatus.OK, results, degraded, stats, None)
    if len(degraded) == len(sources):
        return FanOutResult(ToolStatus.FAILED, [], degraded, stats, _all_failed_error(degraded))
    return FanOutResult(ToolStatus.PARTIAL_DEGRADED, results, degraded, stats, None)
