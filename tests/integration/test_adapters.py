"""三個 Adapter：跨源關聯的假資料、方言正規化、寫入規則、故障注入與隔離。"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
from sqlalchemy.exc import OperationalError
from support import sqlite_url

from enterprise_mcp.adapters.base import (
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    RateLimitedError,
    UnavailableError,
    UpstreamHTTPError,
)
from enterprise_mcp.adapters.faults import FaultMode, FaultSpec
from enterprise_mcp.config import Settings
from enterprise_mcp.container import AppContainer, open_container
from enterprise_mcp.schemas import (
    ContextItem,
    IssuePriority,
    KbUpdateMode,
    OpsEntity,
    OrderStatus,
    Role,
    SourceName,
)
from enterprise_mcp.security.rbac import ROLE_PERMISSIONS

IT, KB, DB = SourceName.ISSUE_TRACKER, SourceName.KNOWLEDGE_BASE, SourceName.OPERATIONAL_DB
VIEWER_PERMS = ROLE_PERMISSIONS[Role.VIEWER]
ADMIN_PERMS = ROLE_PERMISSIONS[Role.ADMIN]
POSTMORTEM = "5f1c2a9e-0c8d-4f43-9a51-2b7d6e3c1001"
ACCOUNT_NOTES = "c47d9e21-7a6b-4e08-b3f2-1d8c5a6e3003"
RUNBOOK = "8a3e7b10-4d2f-4b6a-8c11-5e9f0a7d2002"


@pytest.fixture
async def container(settings: Settings):
    async with open_container(settings) as app:
        yield app


async def search_all(
    app: AppContainer, query: str, *, limit: int = 5, permissions=VIEWER_PERMS
) -> dict[SourceName, list[ContextItem]]:
    adapters = app.adapters.by_name()
    results = await asyncio.gather(
        *(adapters[s].search(query, limit=limit, permissions=permissions) for s in SourceName)
    )
    return dict(zip(SourceName, results, strict=True))


def refs(items: list[ContextItem]) -> list[str]:
    return [item.source_ref for item in items]


# ---------- 跨源關聯的假資料 ----------


async def test_order_number_hits_all_three_sources(container: AppContainer) -> None:
    results = await search_all(container, "ORD-1001")
    assert "OPS-1024" in refs(results[IT])  # 處理這筆訂單的工單
    assert "SUP-311" in refs(results[IT])
    assert POSTMORTEM in refs(results[KB])  # 事後檢討提到這筆訂單
    assert ACCOUNT_NOTES in refs(results[KB])
    assert refs(results[DB])[0] == "ORD-1001"  # 訂單本身


async def test_customer_name_hits_all_three_sources(container: AppContainer) -> None:
    results = await search_all(container, "Northwind Logistics")
    assert {"OPS-1024", "SUP-311", "OPS-1019"} <= set(refs(results[IT]))
    assert {POSTMORTEM, ACCOUNT_NOTES} <= set(refs(results[KB]))
    assert refs(results[DB])[0] == "CUST-1001"
    assert {"ORD-1001", "ORD-1002", "ORD-1003"} <= set(refs(results[DB]))


async def test_incident_keyword_links_tickets_and_postmortem(container: AppContainer) -> None:
    results = await search_all(container, "INC-2026-118")
    assert {"OPS-1024", "OPS-1025", "OPS-1026"} <= set(refs(results[IT]))
    assert refs(results[KB])[0] == POSTMORTEM
    assert results[DB] == []  # 營運庫沒有事故編號，不該硬湊結果


async def test_results_are_ranked_and_scored_within_0_and_1(container: AppContainer) -> None:
    for items in (await search_all(container, "refund webhook", limit=10)).values():
        scores = [item.score for item in items]
        assert scores == sorted(scores, reverse=True)
        assert all(0 < s <= 1 for s in scores)


# ---------- 方言正規化 ----------


async def test_issue_tracker_normalises_the_jira_dialect(container: AppContainer) -> None:
    [item] = [
        i for i in (await search_all(container, "idempotent"))[IT] if i.source_ref == "OPS-1025"
    ]
    assert item.attributes.priority is IssuePriority.CRITICAL  # Jira "Highest"
    assert item.attributes.status == "To Do"
    assert item.attributes.assignee is None
    assert item.updated_at == datetime(2026, 11, 28, 2, 30, tzinfo=UTC)  # "+0000" 格式
    assert item.url == "https://issues.example.test/browse/OPS-1025"


async def test_knowledge_base_flattens_notion_pages_and_blocks(container: AppContainer) -> None:
    [item] = [
        i for i in (await search_all(container, "postmortem"))[KB] if i.source_ref == POSTMORTEM
    ]
    assert item.attributes.space == "Incidents"
    assert item.attributes.version == 3
    assert item.attributes.last_edited_by == "Priya Nair"
    assert item.updated_at == datetime(2026, 12, 2, 3, 15, tzinfo=UTC)  # "Z" 格式


async def test_operational_db_masks_email_without_pii_permission(container: AppContainer) -> None:
    db = container.adapters.operational_db
    [masked] = [i for i in await db.search("CUST-1001", limit=5, permissions=VIEWER_PERMS)
                if i.source_ref == "CUST-1001"]  # fmt: skip
    assert (masked.attributes.email, masked.attributes.email_masked) == (
        "b***@northwind-logistics.example",
        True,
    )
    assert "billing@" not in masked.snippet

    [clear] = [i for i in await db.search("CUST-1001", limit=5, permissions=ADMIN_PERMS)
               if i.source_ref == "CUST-1001"]  # fmt: skip
    assert clear.attributes.email == "billing@northwind-logistics.example"


# ---------- 寫入 ----------


async def test_created_issue_is_searchable(container: AppContainer) -> None:
    issue = await container.adapters.issue_tracker.create_issue(
        project_key="OPS",
        title="ORD-1003 stuck in pending",
        description="Payment authorised but order never moved to paid.",
        priority=IssuePriority.HIGH,
        labels=["payments"],
        reporter="u-operator-01",
    )
    assert (issue.issue_key, issue.priority, issue.status, issue.reporter) == (
        "OPS-1032", IssuePriority.HIGH, "To Do", "u-operator-01",
    )  # fmt: skip
    found = await container.adapters.issue_tracker.search(
        "ORD-1003", limit=5, permissions=VIEWER_PERMS
    )
    assert "OPS-1032" in refs(found)


async def test_create_issue_in_unknown_project_is_rejected(container: AppContainer) -> None:
    with pytest.raises(InvalidRequestError):
        await container.adapters.issue_tracker.create_issue(
            project_key="NOPE", title="x" * 5, description="", priority=IssuePriority.LOW,
            labels=[], reporter="u-operator-01",
        )  # fmt: skip


async def test_kb_update_modes_and_optimistic_locking(container: AppContainer) -> None:
    kb = container.adapters.knowledge_base
    replaced = await kb.update_page(
        page_id=RUNBOOK, content="## Steps\n- Refund in the provider first",
        mode=KbUpdateMode.REPLACE, expected_version=5, editor="u-operator-01",
    )  # fmt: skip
    assert (replaced.version, replaced.content_preview) == (
        6, "## Steps\n- Refund in the provider first",
    )  # fmt: skip
    assert replaced.last_edited_by == "u-operator-01"

    appended = await kb.update_page(
        page_id=RUNBOOK, content="- Then update the order status",
        mode=KbUpdateMode.APPEND, expected_version=None, editor="u-operator-01",
    )  # fmt: skip
    assert appended.version == 7
    assert appended.content_preview.endswith("- Then update the order status")

    with pytest.raises(ConflictError, match="version 7"):
        await kb.update_page(
            page_id=RUNBOOK, content="stale write", mode=KbUpdateMode.REPLACE,
            expected_version=5, editor="u-operator-01",
        )  # fmt: skip
    with pytest.raises(NotFoundError):
        await kb.update_page(
            page_id="missing", content="x", mode=KbUpdateMode.REPLACE,
            expected_version=None, editor="u-operator-01",
        )  # fmt: skip
    with pytest.raises(InvalidRequestError):
        await kb.update_page(
            page_id=RUNBOOK, content="   \n  ", mode=KbUpdateMode.REPLACE,
            expected_version=None, editor="u-operator-01",
        )  # fmt: skip


async def test_order_status_follows_the_state_machine(container: AppContainer) -> None:
    db = container.adapters.operational_db
    order, previous = await db.update_order_status(
        order_id="ORD-1002", new_status=OrderStatus.DELIVERED
    )
    assert (order.status, previous) == (OrderStatus.DELIVERED, OrderStatus.SHIPPED)
    stored = await db.query(entity=OpsEntity.ORDER, order_id="ORD-1002", permissions=VIEWER_PERMS)
    assert stored.orders[0].status is OrderStatus.DELIVERED

    with pytest.raises(ConflictError, match="allowed: cancelled, paid"):
        await db.update_order_status(order_id="ORD-1003", new_status=OrderStatus.SHIPPED)
    with pytest.raises(ConflictError, match="expected 'pending'"):
        await db.update_order_status(
            order_id="ORD-1001",
            new_status=OrderStatus.REFUNDED,
            expected_current_status=OrderStatus.PENDING,
        )
    with pytest.raises(NotFoundError):
        await db.update_order_status(order_id="ORD-9999", new_status=OrderStatus.PAID)


async def test_concurrent_status_updates_only_one_wins(
    container: AppContainer, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = container.adapters.operational_db
    repo = db._repo  # 測試用：強制兩個請求都先讀到舊狀態，才開始寫
    read_order = repo.get_order
    both_have_read = asyncio.Barrier(2)

    async def read_then_wait(order_id: str):
        row = await read_order(order_id)
        await both_have_read.wait()
        return row

    monkeypatch.setattr(repo, "get_order", read_then_wait)
    outcomes = await asyncio.gather(
        db.update_order_status(order_id="ORD-1010", new_status=OrderStatus.SHIPPED),
        db.update_order_status(order_id="ORD-1010", new_status=OrderStatus.CANCELLED),
        return_exceptions=True,
    )
    winners = [o for o in outcomes if not isinstance(o, BaseException)]
    losers = [o for o in outcomes if isinstance(o, BaseException)]
    assert len(winners) == 1 and len(losers) == 1
    # 兩邊都看到 paid、兩個轉換都合法：擋下第二個的只能是 compare-and-set
    assert isinstance(losers[0], ConflictError)
    assert "changed concurrently" in losers[0].message
    monkeypatch.undo()
    stored = await db.query(entity=OpsEntity.ORDER, order_id="ORD-1010", permissions=VIEWER_PERMS)
    assert stored.orders[0].status is winners[0][0].status


async def test_structured_query_filters_truncates_and_validates(container: AppContainer) -> None:
    db = container.adapters.operational_db
    page = await db.query(
        entity=OpsEntity.ORDER, customer_id="CUST-1001", limit=2, permissions=VIEWER_PERMS
    )
    assert ([o.order_id for o in page.orders], page.truncated) == (["ORD-1001", "ORD-1002"], True)
    assert page.orders[0].total_amount == Decimal("12480.00")

    customers = await db.query(
        entity=OpsEntity.CUSTOMER, name_contains="NORTH", permissions=VIEWER_PERMS
    )
    assert [c.customer_id for c in customers.customers] == ["CUST-1001"]
    assert customers.customers[0].email_masked is True

    with pytest.raises(InvalidRequestError):
        await db.query(entity=OpsEntity.CUSTOMER, status=OrderStatus.PAID, permissions=VIEWER_PERMS)
    with pytest.raises(InvalidRequestError):
        await db.query(entity=OpsEntity.ORDER, name_contains="north", permissions=VIEWER_PERMS)


# ---------- 故障注入：每種故障 × 每個來源 ----------


@pytest.mark.parametrize("source", list(SourceName))
@pytest.mark.parametrize(
    ("spec", "error_type", "retry_after", "native"),
    [
        ("rate_limit:retry_after=12", RateLimitedError, 12.0, {"http": 429, "sqlstate": "53300"}),
        ("unavailable", UnavailableError, None, {"http": 503, "sqlstate": "08006"}),
    ],
)
async def test_injected_failures_are_translated_from_native_errors(
    container: AppContainer, source: SourceName, spec: str, error_type: type, retry_after, native
) -> None:
    adapter = container.adapters.by_name()[source]
    with container.faults.override(source, FaultSpec.parse(spec)):
        with pytest.raises(error_type) as caught:
            await adapter.search("ORD-1001", limit=3, permissions=VIEWER_PERMS)
    assert caught.value.retry_after_sec == retry_after

    cause = caught.value.__cause__  # 證明走的是「原生失敗 → 翻譯」這條路
    if source is DB:
        assert isinstance(cause, OperationalError)
        assert cause.orig.sqlstate == native["sqlstate"]
    else:
        assert isinstance(cause, UpstreamHTTPError)
        assert cause.status == native["http"]

    assert await adapter.search("ORD-1001", limit=3, permissions=VIEWER_PERMS)  # 離開後恢復


@pytest.mark.parametrize("source", list(SourceName))
async def test_injected_timeout_is_cut_by_the_callers_deadline(
    container: AppContainer, source: SourceName
) -> None:
    adapter = container.adapters.by_name()[source]
    with container.faults.override(source, FaultSpec.parse("timeout:delay=10")):
        started = time.perf_counter()
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(
                adapter.search("ORD-1001", limit=3, permissions=VIEWER_PERMS), timeout=0.2
            )
        assert time.perf_counter() - started < 1.0


async def test_only_kb_times_out_and_only_issue_tracker_rate_limits(
    container: AppContainer,
) -> None:
    """需求範例：只讓 Notion 逾時、只讓 GitHub 回 429，營運庫照常。"""
    adapters = container.adapters.by_name()
    with (
        container.faults.override(KB, FaultSpec.parse("timeout:delay=10")),
        container.faults.override(IT, FaultSpec.parse("rate_limit:retry_after=30")),
    ):
        started = time.perf_counter()
        it, kb, db = await asyncio.gather(
            *(
                asyncio.wait_for(
                    adapters[s].search("ORD-1001", limit=3, permissions=VIEWER_PERMS), timeout=0.3
                )
                for s in (IT, KB, DB)
            ),
            return_exceptions=True,
        )
        elapsed = time.perf_counter() - started

    assert isinstance(it, RateLimitedError) and it.retry_after_sec == 30
    assert isinstance(kb, TimeoutError)
    assert refs(db)[0] == "ORD-1001"
    assert elapsed < 1.0


async def test_injected_write_failures_leave_no_partial_state(container: AppContainer) -> None:
    adapters = container.adapters
    with container.faults.override(IT, FaultSpec.parse("rate_limit")):
        with pytest.raises(RateLimitedError):
            await adapters.issue_tracker.create_issue(
                project_key="OPS", title="Should never exist", description="", labels=[],
                priority=IssuePriority.LOW, reporter="u-operator-01",
            )  # fmt: skip
    assert (
        await adapters.issue_tracker.search("never exist", limit=5, permissions=VIEWER_PERMS) == []
    )

    with container.faults.override(DB, FaultSpec.parse("unavailable")):
        with pytest.raises(UnavailableError):
            await adapters.operational_db.update_order_status(
                order_id="ORD-1010", new_status=OrderStatus.SHIPPED
            )
    stored = await adapters.operational_db.query(
        entity=OpsEntity.ORDER, order_id="ORD-1010", permissions=VIEWER_PERMS
    )
    assert stored.orders[0].status is OrderStatus.PAID

    with container.faults.override(KB, FaultSpec.parse("rate_limit:ops=write")):
        with pytest.raises(RateLimitedError):
            await adapters.knowledge_base.update_page(
                page_id=RUNBOOK, content="lost", mode=KbUpdateMode.REPLACE,
                expected_version=None, editor="u-operator-01",
            )  # fmt: skip
        # 只注入寫入：讀取照常，而且內容沒變
        [runbook] = [i for i in await adapters.knowledge_base.search(
            "runbook", limit=5, permissions=VIEWER_PERMS) if i.source_ref == RUNBOOK]  # fmt: skip
        assert runbook.attributes.version == 5


# ---------- 隔離：故障狀態跟著 container 走 ----------


async def test_a_fault_set_without_cleanup_stays_inside_its_container(
    container: AppContainer,
) -> None:
    # 故意不還原：下一個測試會拿到新的 container，看不到這個設定
    container.faults.set(IT, FaultSpec.parse("unavailable"))
    with pytest.raises(UnavailableError):
        await container.adapters.issue_tracker.search("ORD-1001", limit=1, permissions=VIEWER_PERMS)


async def test_a_fresh_container_starts_with_no_faults(container: AppContainer) -> None:
    assert all(container.faults.spec_for(s).mode is FaultMode.NONE for s in SourceName)
    assert await container.adapters.issue_tracker.search(
        "ORD-1001", limit=1, permissions=VIEWER_PERMS
    )


async def test_two_live_containers_do_not_share_faults(settings: Settings, tmp_path: Path) -> None:
    other = settings.model_copy(
        update={
            "ops_database_url": sqlite_url(tmp_path / "other-ops.db"),
            "audit_database_url": sqlite_url(tmp_path / "other-audit.db"),
        }
    )
    async with open_container(settings) as a, open_container(other) as b:
        with a.faults.override(KB, FaultSpec.parse("unavailable")):
            with pytest.raises(UnavailableError):
                await a.adapters.knowledge_base.search("runbook", limit=1, permissions=VIEWER_PERMS)
            assert await b.adapters.knowledge_base.search(
                "runbook", limit=1, permissions=VIEWER_PERMS
            )


async def test_settings_configure_faults_per_container(settings: Settings) -> None:
    faulty = settings.model_copy(update={"fault_issue_tracker": "rate_limit:retry_after=5"})
    async with open_container(faulty) as app:
        with pytest.raises(RateLimitedError) as caught:
            await app.adapters.issue_tracker.search("ORD-1001", limit=1, permissions=VIEWER_PERMS)
        assert caught.value.retry_after_sec == 5
        assert await app.adapters.knowledge_base.search(
            "ORD-1001", limit=1, permissions=VIEWER_PERMS
        )


# ---------- 啟動時營運庫就壞掉 ----------


async def test_operational_db_down_at_startup_degrades_only_that_source(
    settings: Settings, tmp_path: Path
) -> None:
    broken = settings.model_copy(update={"ops_database_url": sqlite_url(tmp_path)})  # 路徑是資料夾
    async with open_container(broken) as app:  # 不會因此起不來
        with pytest.raises(UnavailableError):
            await app.adapters.operational_db.search("ORD-1001", limit=3, permissions=VIEWER_PERMS)
        assert await app.adapters.issue_tracker.search(
            "ORD-1001", limit=3, permissions=VIEWER_PERMS
        )
        assert await app.adapters.knowledge_base.search(
            "ORD-1001", limit=3, permissions=VIEWER_PERMS
        )
