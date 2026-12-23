"""search_enterprise_context：每源獨立 timeout、三種狀態語意、跨源排序、故障隔離。

全部透過 MCP 協定呼叫正式工具；故障用 FaultInjector 注入到單一來源。
"""

from __future__ import annotations

import copy
import time
from typing import Any

import pytest
from support.harness import POSTMORTEM, VIEWER, body, running_server

from enterprise_mcp.adapters.faults import FaultSpec
from enterprise_mcp.config import Settings
from enterprise_mcp.schemas import SourceName
from enterprise_mcp.seed import load_seed

IT, KB, DB = SourceName.ISSUE_TRACKER, SourceName.KNOWLEDGE_BASE, SourceName.OPERATIONAL_DB


async def _search(h, **arguments: Any) -> tuple[Any, dict[str, Any]]:
    result = await h.call("search_enterprise_context", **{**VIEWER, **arguments})
    return result, body(result)


def _sources_in_results(data: dict[str, Any]) -> set[str]:
    return {item["source"] for item in data["results"]}


@pytest.fixture
def fast(settings: Settings) -> Settings:
    """逾時情境用較短的 timeout 讓測試跑得快；預設 2 秒的行為由專門的測試驗證。"""
    return settings.model_copy(update={"source_timeout_sec": 0.3})


# ---------- 狀態 1：全部成功 ----------


async def test_all_sources_ok(settings: Settings) -> None:
    async with running_server(settings) as h:
        result, data = await _search(h, query="ORD-1001")
    assert (result.is_error, data["status"], data["error"]) == (False, "ok", None)
    assert data["degraded_sources"] == []
    assert _sources_in_results(data) == {"issue_tracker", "knowledge_base", "operational_db"}
    assert [(s["source"], s["ok"]) for s in data["source_stats"]] == [
        ("issue_tracker", True),
        ("knowledge_base", True),
        ("operational_db", True),
    ]


# ---------- 核心：慢的來源被自己的 2 秒時限切掉，不拖累整體 ----------


async def test_a_10s_source_is_cut_at_the_default_2s_timeout(settings: Settings) -> None:
    assert settings.source_timeout_sec == 2.0
    async with running_server(settings) as h:
        with h.faults.override(KB, FaultSpec.parse("timeout:delay=10")):
            started = time.perf_counter()
            result, data = await _search(h, query="ORD-1001")
            elapsed = time.perf_counter() - started

    assert 2.0 <= elapsed < 2.5, f"took {elapsed:.2f}s"  # 有等滿 KB 的時限，但沒等 10 秒
    assert (result.is_error, data["status"]) == (False, "partial_degraded")
    [kb] = data["degraded_sources"]
    assert (kb["source"], kb["error_code"], kb["retry_after_sec"]) == (
        "knowledge_base",
        "TIMEOUT",
        None,
    )
    assert 1900 <= kb["elapsed_ms"] < 2500

    stats = {s["source"]: s for s in data["source_stats"]}
    assert stats["issue_tracker"]["ok"] and stats["operational_db"]["ok"]
    assert stats["issue_tracker"]["elapsed_ms"] < 500  # 正常來源不受慢來源影響
    assert _sources_in_results(data) == {"issue_tracker", "operational_db"}


# ---------- 狀態 2：部分失敗 ----------


@pytest.mark.parametrize(
    ("source", "spec", "code", "retry_after"),
    [
        (IT, "rate_limit:retry_after=30", "RATE_LIMITED", 30.0),
        (KB, "timeout:delay=10", "TIMEOUT", None),
        (DB, "unavailable", "UNAVAILABLE", None),
    ],
)
async def test_one_failing_source_degrades_the_response(
    fast: Settings, source: SourceName, spec: str, code: str, retry_after: float | None
) -> None:
    async with running_server(fast) as h:
        with h.faults.override(source, FaultSpec.parse(spec)):
            result, data = await _search(h, query="Northwind Logistics")

    assert (result.is_error, data["status"], data["error"]) == (False, "partial_degraded", None)
    [degraded] = data["degraded_sources"]
    assert (degraded["source"], degraded["error_code"], degraded["retry_after_sec"]) == (
        source.value,
        code,
        retry_after,
    )
    healthy = {s.value for s in SourceName} - {source.value}
    assert _sources_in_results(data) == healthy  # 其餘來源照常回傳


async def test_rate_limit_and_timeout_together(fast: Settings) -> None:
    """需求範例：Notion 逾時、GitHub 回 429，營運庫照常。"""
    async with running_server(fast) as h:
        with (
            h.faults.override(KB, FaultSpec.parse("timeout:delay=10")),
            h.faults.override(IT, FaultSpec.parse("rate_limit:retry_after=30")),
        ):
            result, data = await _search(h, query="ORD-1001")

    assert (result.is_error, data["status"]) == (False, "partial_degraded")
    assert {
        (d["source"], d["error_code"], d["retry_after_sec"]) for d in data["degraded_sources"]
    } == {
        ("issue_tracker", "RATE_LIMITED", 30.0),
        ("knowledge_base", "TIMEOUT", None),
    }
    assert [i["source_ref"] for i in data["results"]] == ["ORD-1001"]


# ---------- 狀態 3：請求的來源全部失敗 ----------


async def test_all_sources_failing_is_failed(fast: Settings) -> None:
    async with running_server(fast) as h:
        with (
            h.faults.override(IT, FaultSpec.parse("rate_limit:retry_after=30")),
            h.faults.override(KB, FaultSpec.parse("timeout:delay=10")),
            h.faults.override(DB, FaultSpec.parse("unavailable")),
        ):
            result, data = await _search(h, query="ORD-1001")

    assert (result.is_error, data["status"], data["results"]) == (True, "failed", [])
    assert len(data["degraded_sources"]) == 3
    assert data["error"]["code"] == "UNAVAILABLE"  # 失敗類型不同時歸成 UNAVAILABLE
    assert data["error"]["retryable"] is True
    assert data["error"]["retry_after_sec"] == 30.0
    assert "issue_tracker (RATE_LIMITED)" in data["error"]["message"]


async def test_all_sources_rate_limited_keeps_the_specific_code(settings: Settings) -> None:
    async with running_server(settings) as h:
        with (
            h.faults.override(IT, FaultSpec.parse("rate_limit:retry_after=10")),
            h.faults.override(KB, FaultSpec.parse("rate_limit:retry_after=20")),
            h.faults.override(DB, FaultSpec.parse("rate_limit:retry_after=30")),
        ):
            _, data = await _search(h, query="ORD-1001")
    assert (data["status"], data["error"]["code"], data["error"]["retry_after_sec"]) == (
        "failed",
        "RATE_LIMITED",
        30.0,  # 等最慢恢復的那個來源
    )


async def test_status_is_judged_against_the_requested_sources(settings: Settings) -> None:
    async with running_server(settings) as h:
        with h.faults.override(KB, FaultSpec.parse("unavailable")):
            _, without_kb = await _search(
                h, query="ORD-1001", sources=["issue_tracker", "operational_db"]
            )
            only_kb_result, only_kb = await _search(h, query="ORD-1001", sources=["knowledge_base"])

    assert without_kb["status"] == "ok"  # 壞掉的 KB 沒被請求，不影響狀態
    assert without_kb["sources_requested"] == ["issue_tracker", "operational_db"]
    assert (only_kb_result.is_error, only_kb["status"]) == (True, "failed")
    assert only_kb["error"]["code"] == "UNAVAILABLE"


# ---------- 排序與來源標示 ----------


async def test_results_are_merged_ranked_and_labelled(settings: Settings) -> None:
    async with running_server(settings) as h:
        _, data = await _search(h, query="Northwind Logistics", limit_per_source=5)

    results = data["results"]
    keys = [(r["score"], r["updated_at"]) for r in results]
    assert keys == sorted(keys, reverse=True)  # 分數降冪，同分看更新時間
    assert _sources_in_results(data) == {"issue_tracker", "knowledge_base", "operational_db"}
    for item in results:
        assert item["source"] in {"issue_tracker", "knowledge_base", "operational_db"}
        assert item["source_ref"] and item["url"].startswith("https://")
        assert item["attributes"]["kind"] in {"issue", "kb_page", "customer", "order"}
    assert results[0]["score"] == 1.0
    stats = {s["source"]: s["item_count"] for s in data["source_stats"]}
    assert sum(stats.values()) == len(results)


async def test_incident_query_puts_the_postmortem_and_tickets_together(settings: Settings) -> None:
    async with running_server(settings) as h:
        _, data = await _search(h, query="INC-2026-118")
    refs = [r["source_ref"] for r in data["results"]]
    assert POSTMORTEM in refs and {"OPS-1024", "OPS-1025", "OPS-1026"} <= set(refs)
    assert data["status"] == "ok"  # 營運庫沒命中也是成功（回 0 筆），不是失敗


async def test_limit_per_source_caps_each_source(settings: Settings) -> None:
    async with running_server(settings) as h:
        _, data = await _search(h, query="Northwind Logistics", limit_per_source=1)
    assert all(s["item_count"] <= 1 for s in data["source_stats"])
    assert len(data["results"]) <= 3


# ---------- 非預期的錯誤也只影響那一個來源 ----------


async def test_an_unexpected_crash_in_one_adapter_is_isolated(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "dsn=postgres://admin:hunter2@db"

    async def crash(*_: Any, **__: Any) -> None:
        raise RuntimeError(secret)

    async with running_server(settings) as h:
        monkeypatch.setattr(h.app.adapters.knowledge_base, "search", crash)
        result, data = await _search(h, query="ORD-1001")

    assert data["status"] == "partial_degraded"
    [kb] = data["degraded_sources"]
    assert (kb["source"], kb["error_code"], kb["message"]) == (
        "knowledge_base",
        "INTERNAL_ERROR",
        "internal error",
    )
    assert secret not in result.content[0].text


@pytest.mark.parametrize(
    "arguments",
    [
        {"query": "ORD-1001", "sources": []},
        {"query": "ORD-1001", "sources": ["github"]},
        {"query": "ORD-1001", "limit_per_source": 0},
        {"query": ""},
    ],
)
async def test_invalid_search_arguments(settings: Settings, arguments: dict[str, Any]) -> None:
    async with running_server(settings) as h:
        result, data = await _search(h, **arguments)
    assert (result.is_error, data["error"]["code"]) == (True, "INVALID_ARGUMENT")


# ---------- 中文查詢 ----------


@pytest.fixture
def chinese_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    """內建假資料全是英文，這裡在三個來源各加一筆中文資料，走的是正式的載入路徑。"""

    def load_with_chinese(name: str) -> dict[str, Any]:
        data = load_seed(name)
        if name == "issues":
            issue = copy.deepcopy(data["issues"][0])
            issue["key"] = "OPS-2001"
            issue["fields"] |= {
                "summary": "重複扣款客訴",
                "description": "背景說明。" * 60 + "客戶要求依退款政策處理。" + "後續追蹤。" * 60,
                "labels": [],
            }
            data["issues"].append(issue)
        elif name == "kb_pages":
            page = copy.deepcopy(data["pages"][0])
            page |= {
                "id": "0d9b6c52-7a41-4e0f-9c33-1f2e3d4c5001",
                "title": "企業客戶退款政策",
                "blocks": [{"type": "paragraph", "text": "三十天內可全額退款。"}],
            }
            data["pages"].append(page)
        elif name == "operational":
            data["customers"].append(
                data["customers"][0]
                | {
                    "customer_id": "CUST-2001",
                    "name": "退款政策顧問公司",
                    "email": "ap@refund.example",
                }
            )
            data["orders"].append(
                data["orders"][0] | {"order_id": "ORD-2001", "customer_id": "CUST-2001"}
            )
        return data

    monkeypatch.setattr("enterprise_mcp.container.load_seed", load_with_chinese)


async def test_chinese_query_finds_all_three_sources(
    settings: Settings, chinese_seed: None
) -> None:
    async with running_server(settings) as h:
        result, data = await _search(h, query="退款政策")

    assert (result.is_error, data["status"]) == (False, "ok")
    found = {item["source_ref"]: item for item in data["results"]}
    assert set(found) == {
        "OPS-2001",
        "0d9b6c52-7a41-4e0f-9c33-1f2e3d4c5001",
        "CUST-2001",
        "ORD-2001",
    }
    assert found["CUST-2001"]["score"] == 1.0
    assert "退款政策" in found["OPS-2001"]["snippet"]  # 命中在長內文中段，摘錄要落在那裡


async def test_mixed_language_query_uses_both_parts(settings: Settings, chinese_seed: None) -> None:
    async with running_server(settings) as h:
        _, data = await _search(h, query="refund 退款")
    refs = {item["source_ref"] for item in data["results"]}
    assert {POSTMORTEM, "0d9b6c52-7a41-4e0f-9c33-1f2e3d4c5001"} <= refs


async def test_longest_chinese_query_does_not_break_any_source(settings: Settings) -> None:
    """500 字的中文會切出 499 個詞；SQLite 的運算式深度上限是 1000。"""
    query = "".join(chr(0x4E00 + i) for i in range(500))
    async with running_server(settings) as h:
        _, data = await _search(h, query=query)
    assert (data["status"], data["degraded_sources"]) == ("ok", [])
