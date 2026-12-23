"""上游失敗的翻譯與共用比對工具。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import pytest
from sqlalchemy.exc import IntegrityError, OperationalError

from enterprise_mcp.adapters.base import (
    AdapterError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    RateLimitedError,
    UnavailableError,
    UpstreamHTTPError,
    UpstreamTimeoutError,
    parse_retry_after,
    translate_http_error,
)
from enterprise_mcp.adapters.matching import score, snippet, tokenize
from enterprise_mcp.adapters.operational_db.adapter import SimulatedDriverError, translate_db_error
from enterprise_mcp.schemas import ErrorCode, SourceName

IT = SourceName.ISSUE_TRACKER


def test_retry_after_accepts_seconds_and_http_dates() -> None:
    now = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    assert parse_retry_after("30") == 30.0
    assert (
        parse_retry_after(format_datetime(now + timedelta(seconds=90), usegmt=True), now=now)
        == 90.0
    )
    assert parse_retry_after("soon") is None
    assert parse_retry_after(None) is None


@pytest.mark.parametrize(
    ("status", "error_type", "code"),
    [
        (429, RateLimitedError, ErrorCode.RATE_LIMITED),
        (503, UnavailableError, ErrorCode.UNAVAILABLE),
        (502, UnavailableError, ErrorCode.UNAVAILABLE),
        (408, UpstreamTimeoutError, ErrorCode.TIMEOUT),
        (404, NotFoundError, ErrorCode.NOT_FOUND),
        (409, ConflictError, ErrorCode.CONFLICT),
        (400, InvalidRequestError, ErrorCode.INVALID_ARGUMENT),
        (401, UnavailableError, ErrorCode.UNAVAILABLE),
        (500, UnavailableError, ErrorCode.UNAVAILABLE),
        (418, AdapterError, ErrorCode.INTERNAL_ERROR),
    ],
)
def test_http_status_translation(status: int, error_type: type, code: ErrorCode) -> None:
    error = translate_http_error(IT, UpstreamHTTPError(status))
    assert type(error) is error_type
    assert error.to_tool_error().code is code


def test_429_keeps_retry_after_from_headers() -> None:
    error = translate_http_error(IT, UpstreamHTTPError(429, headers={"Retry-After": "17"}))
    tool_error = error.to_tool_error()
    assert (tool_error.retryable, tool_error.retry_after_sec) == (True, 17.0)


@pytest.mark.parametrize(
    ("exc", "error_type"),
    [
        (
            OperationalError("q", None, SimulatedDriverError("too many", "53300", 5)),
            RateLimitedError,
        ),
        (
            OperationalError("q", None, SimulatedDriverError("canceled", "57014")),
            UpstreamTimeoutError,
        ),
        (OperationalError("q", None, SimulatedDriverError("refused", "08006")), UnavailableError),
        (OperationalError("q", None, Exception("unable to open database file")), UnavailableError),
        (ConnectionRefusedError("refused"), UnavailableError),
        (IntegrityError("q", None, Exception("duplicate key")), AdapterError),
    ],
)
def test_database_error_translation(exc: BaseException, error_type: type) -> None:
    assert type(translate_db_error(SourceName.OPERATIONAL_DB, exc)) is error_type


def test_tokenize_keeps_business_identifiers_whole() -> None:
    assert tokenize("Why was ORD-1001 charged twice? see INC-2026-118") == [
        "why", "was", "ord-1001", "charged", "twice", "see", "inc-2026-118",
    ]  # fmt: skip


def test_score_is_bounded_and_weighted() -> None:
    tokens = tokenize("northwind refund")
    assert score(tokens, [("Northwind Logistics", 1.0)]) == 0.5
    assert score(tokens, [("Northwind refund", 1.0)]) == 1.0
    assert score(tokens, [("northwind", 1.0), ("refund", 0.6)]) == 0.8
    assert score([], [("anything", 1.0)]) == 0.0


def test_snippet_centres_on_the_first_hit() -> None:
    text = "filler " * 60 + "ORD-1001 was captured twice " + "tail " * 60
    cut = snippet(text, ["ord-1001"], width=80)
    assert "ORD-1001" in cut and cut.startswith("…") and cut.endswith("…")
    assert len(cut) <= 82


def test_upstream_error_details_are_flattened_for_both_dialects() -> None:
    jira = UpstreamHTTPError(429, body={"errorMessages": ["Rate limit exceeded.", "Try later."]})
    notion = UpstreamHTTPError(409, body={"message": "page is at version 7"})
    assert translate_http_error(IT, jira).message == (
        "rate limited (HTTP 429): Rate limit exceeded.; Try later."
    )
    assert translate_http_error(IT, notion).message == "conflict (HTTP 409): page is at version 7"


# ---------- 中文比對 ----------


@pytest.mark.parametrize(
    ("query", "tokens"),
    [
        ("退款政策", ["退款", "款政", "政策"]),
        ("退", ["退"]),  # 單字查詢保留單字
        ("refund 退款", ["refund", "退款"]),
        ("ORD-1001重複扣款", ["ord-1001", "重複", "複扣", "扣款"]),  # 中英文之間沒有空白
        ("退款，退款！", ["退款"]),  # 標點斷詞、重複的詞只留一個
        ("𠮷野家", ["𠮷野", "野家"]),  # 基本平面以外的漢字
    ],
)
def test_tokenize_splits_chinese_into_bigrams(query: str, tokens: list[str]) -> None:
    assert tokenize(query) == tokens


def test_chinese_score_rewards_the_closer_match() -> None:
    tokens = tokenize("退款政策")
    assert score(tokens, [("企業客戶退款政策", 1.0)]) == 1.0
    assert score(tokens, [("退款流程", 1.0)]) == round(1 / 3, 4)
    assert score(tokens, [("出貨時程", 1.0)]) == 0.0


def test_snippet_centres_on_a_chinese_hit() -> None:
    text = "前言說明" * 60 + "退款政策以三十天為限" + "附錄資料" * 60
    cut = snippet(text, tokenize("退款政策"), width=80)
    assert "退款政策以三十天為限" in cut and cut.startswith("…") and cut.endswith("…")
    assert len(cut) <= 82
