"""Adapter 的統一介面與錯誤家族。

只有「搜尋」是統一介面；寫入是各來源特有的強型別方法，不硬塞成一個 ``write(dict)``。
上游的失敗（HTTP 狀態碼、資料庫例外）一律在 Adapter 內翻譯成 ``AdapterError``，
呼叫端（扇出查詢、工具 handler）只需要認得一種錯誤。
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, ClassVar, Protocol, runtime_checkable

from ..schemas.common import ErrorCode, Permission, SourceName, ToolError
from ..schemas.context import ContextItem


@runtime_checkable
class SourceAdapter(Protocol):
    name: SourceName

    async def search(
        self, query: str, *, limit: int, permissions: frozenset[Permission]
    ) -> list[ContextItem]:
        """依關鍵字搜尋，回傳已正規化、依相關度排序的結果（最多 ``limit`` 筆）。"""
        ...


class AdapterError(Exception):
    code: ClassVar[ErrorCode] = ErrorCode.INTERNAL_ERROR
    retryable: ClassVar[bool] = False

    def __init__(
        self, source: SourceName, message: str, *, retry_after_sec: float | None = None
    ) -> None:
        super().__init__(f"[{source.value}] {message}")
        self.source = source
        self.message = message
        self.retry_after_sec = retry_after_sec

    def to_tool_error(self) -> ToolError:
        return ToolError(
            code=self.code,
            message=f"{self.source.value}: {self.message}"[:500],
            retryable=self.retryable,
            retry_after_sec=self.retry_after_sec,
        )


class RateLimitedError(AdapterError):
    code = ErrorCode.RATE_LIMITED
    retryable = True


class UnavailableError(AdapterError):
    code = ErrorCode.UNAVAILABLE
    retryable = True


class UpstreamTimeoutError(AdapterError):
    code = ErrorCode.TIMEOUT
    retryable = True


class NotFoundError(AdapterError):
    code = ErrorCode.NOT_FOUND


class ConflictError(AdapterError):
    code = ErrorCode.CONFLICT


class InvalidRequestError(AdapterError):
    code = ErrorCode.INVALID_ARGUMENT


class UpstreamHTTPError(Exception):
    """HTTP 型來源（Jira、Notion）的 client 失敗時丟出；狀態碼與標頭照上游原樣保留。"""

    def __init__(
        self,
        status: int,
        *,
        headers: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(f"upstream HTTP {status}")
        self.status = status
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.body = dict(body or {})


def parse_retry_after(value: str | None, *, now: datetime | None = None) -> float | None:
    """Retry-After 可以是秒數或 HTTP-date（RFC 9110 §10.2.3）。"""
    if value is None or not value.strip():
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - (now or datetime.now(UTC))).total_seconds())


def translate_http_error(source: SourceName, error: UpstreamHTTPError) -> AdapterError:
    status = error.status
    retry_after = parse_retry_after(error.headers.get("retry-after"))
    raw_detail = error.body.get("message") or error.body.get("errorMessages") or ""
    # Notion 給字串，Jira 給字串陣列
    detail = "; ".join(map(str, raw_detail)) if isinstance(raw_detail, list) else str(raw_detail)
    detail = detail.strip()
    suffix = f": {detail}" if detail else ""
    if status == 429:
        return RateLimitedError(
            source, f"rate limited (HTTP 429){suffix}", retry_after_sec=retry_after
        )
    if status in (502, 503, 504):
        return UnavailableError(
            source, f"service unavailable (HTTP {status}){suffix}", retry_after_sec=retry_after
        )
    if status == 408:
        return UpstreamTimeoutError(source, "upstream request timeout (HTTP 408)")
    if status == 404:
        return NotFoundError(source, f"not found{suffix}")
    if status in (409, 412):
        return ConflictError(source, f"conflict (HTTP {status}){suffix}")
    if status in (400, 422):
        return InvalidRequestError(source, f"rejected by upstream (HTTP {status}){suffix}")
    if status in (401, 403):
        # 是我們這端的憑證或權限設定有問題，對呼叫者而言就是暫時用不了
        return UnavailableError(source, f"upstream rejected our credentials (HTTP {status})")
    if status >= 500:
        return UnavailableError(source, f"upstream error (HTTP {status})")
    return AdapterError(source, f"unexpected upstream response (HTTP {status})")
