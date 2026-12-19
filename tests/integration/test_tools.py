"""正式工具的業務行為：email 權限遮罩、結構化查詢、寫入後的實際效果與錯誤對照。"""

from __future__ import annotations

from typing import Any

import pytest
from support.harness import ADMIN, OPERATOR, RUNBOOK, VIEWER, body, running_server

from enterprise_mcp.adapters.faults import FaultSpec
from enterprise_mcp.config import Settings
from enterprise_mcp.schemas import ErrorCode, SourceName
from enterprise_mcp.schemas.audit import AuditOutcome

FULL_EMAIL = "billing@northwind-logistics.example"
MASKED_EMAIL = "b***@northwind-logistics.example"

ROLES = {
    "viewer": (VIEWER, MASKED_EMAIL, True),
    "operator": (OPERATOR, MASKED_EMAIL, True),
    "admin": (ADMIN, FULL_EMAIL, False),
    "admin acting as operator": (
        {"actor_id": "u-admin-01", "role": "operator"},
        MASKED_EMAIL,
        True,
    ),
}


# ---------- 只有 admin 看得到完整 email：兩支工具都要生效 ----------


@pytest.mark.parametrize("who", list(ROLES))
async def test_email_masking_in_search_enterprise_context(settings: Settings, who: str) -> None:
    identity, expected_email, masked = ROLES[who]
    async with running_server(settings) as h:
        result = await h.call("search_enterprise_context", query="CUST-1001", **identity)
    data = body(result)
    [customer] = [r for r in data["results"] if r["source_ref"] == "CUST-1001"]
    assert customer["attributes"]["email"] == expected_email
    assert customer["attributes"]["email_masked"] is masked
    if masked:
        assert FULL_EMAIL not in result.content[0].text  # 連 snippet 裡也不能出現


@pytest.mark.parametrize("who", list(ROLES))
async def test_email_masking_in_query_operational_db(settings: Settings, who: str) -> None:
    identity, expected_email, masked = ROLES[who]
    async with running_server(settings) as h:
        result = await h.call(
            "query_operational_db", entity="customer", customer_id="CUST-1001", **identity
        )
    [customer] = body(result)["customers"]
    assert (customer["email"], customer["email_masked"]) == (expected_email, masked)
    if masked:
        assert FULL_EMAIL not in result.content[0].text


# ---------- query_operational_db ----------


async def test_query_orders_with_filters_and_truncation(settings: Settings) -> None:
    async with running_server(settings) as h:
        page = body(
            await h.call(
                "query_operational_db", entity="order", customer_id="CUST-1001", limit=2, **VIEWER
            )
        )
        paid = body(await h.call("query_operational_db", entity="order", status="paid", **VIEWER))
    assert [o["order_id"] for o in page["orders"]] == ["ORD-1001", "ORD-1002"]
    assert (page["truncated"], page["entity"], page["customers"]) == (True, "order", [])
    assert page["orders"][0]["total_amount"] == "12480.00"  # Decimal 以字串傳輸，不失精度
    assert {o["order_id"] for o in paid["orders"]} == {"ORD-1001", "ORD-1010"}


@pytest.mark.parametrize(
    "arguments",
    [
        {"entity": "customer", "status": "paid"},  # 篩選條件不屬於這個 entity
        {"entity": "order", "name_contains": "north"},
        {"entity": "order", "order_id": "O-1"},  # 編號格式不對
        {"entity": "invoice"},
        {"entity": "order", "limit": 101},
    ],
)
async def test_query_rejects_invalid_filters(settings: Settings, arguments: dict[str, Any]) -> None:
    async with running_server(settings) as h:
        result = await h.call("query_operational_db", **arguments, **VIEWER)
    assert (result.is_error, body(result)["error"]["code"]) == (True, "INVALID_ARGUMENT")


async def test_query_reports_an_unavailable_database(settings: Settings) -> None:
    async with running_server(settings) as h:
        with h.faults.override(
            SourceName.OPERATIONAL_DB, FaultSpec.parse("rate_limit:retry_after=7")
        ):
            result = await h.call("query_operational_db", entity="order", **VIEWER)
    error = body(result)["error"]
    assert (result.is_error, error["code"], error["retryable"], error["retry_after_sec"]) == (
        True,
        "RATE_LIMITED",
        True,
        7.0,
    )


# ---------- 寫入工具：實際效果 ----------


async def test_create_issue_is_visible_in_search(settings: Settings) -> None:
    async with running_server(settings) as h:
        created = body(
            await h.call(
                "create_issue",
                title="ORD-1003 stuck in pending",
                priority="high",
                labels=["payments"],
                **OPERATOR,
            )
        )
        assert created["issue"]["issue_key"] == "OPS-1032"
        assert created["issue"]["reporter"] == "u-operator-01"
        found = body(await h.call("search_enterprise_context", query="ORD-1003", **VIEWER))
    assert "OPS-1032" in [r["source_ref"] for r in found["results"]]


async def test_kb_update_bumps_the_version_and_rejects_stale_writes(settings: Settings) -> None:
    async with running_server(settings) as h:
        ok = body(
            await h.call(
                "update_kb_page",
                page_id=RUNBOOK,
                content="## Steps\n- Refund first",
                expected_version=5,
                **OPERATOR,
            )
        )
        assert (ok["page"]["version"], ok["page"]["last_edited_by"]) == (6, "u-operator-01")
        stale = await h.call(
            "update_kb_page", page_id=RUNBOOK, content="late", expected_version=5, **OPERATOR
        )
        missing = await h.call("update_kb_page", page_id="nope", content="x", **OPERATOR)
        audit = (await h.audit.query()).records

    assert (stale.is_error, body(stale)["error"]["code"]) == (True, "CONFLICT")
    assert body(missing)["error"]["code"] == "NOT_FOUND"
    assert [(r.outcome, r.error_code) for r in audit] == [
        (AuditOutcome.SUCCESS, None),
        (AuditOutcome.FAILED, ErrorCode.CONFLICT),
        (AuditOutcome.FAILED, ErrorCode.NOT_FOUND),
    ]


async def test_order_status_update_is_persisted(settings: Settings) -> None:
    async with running_server(settings) as h:
        updated = body(
            await h.call(
                "update_order_status",
                order_id="ORD-1001",
                new_status="refunded",
                reason="duplicate capture refunded (OPS-1024)",
                expected_current_status="paid",
                **ADMIN,
            )
        )
        stored = body(
            await h.call("query_operational_db", entity="order", order_id="ORD-1001", **VIEWER)
        )
        again = await h.call(
            "update_order_status",
            order_id="ORD-1001",
            new_status="refunded",
            reason="retry",
            expected_current_status="paid",
            **ADMIN,
        )
    assert (updated["order"]["status"], updated["previous_status"]) == ("refunded", "paid")
    assert stored["orders"][0]["status"] == "refunded"
    assert body(again)["error"]["code"] == "CONFLICT"  # 樂觀鎖：狀態已經不是 paid


async def test_upstream_rate_limit_on_write_is_reported_and_audited(settings: Settings) -> None:
    async with running_server(settings) as h:
        with h.faults.override(
            SourceName.ISSUE_TRACKER, FaultSpec.parse("rate_limit:retry_after=15")
        ):
            result = await h.call("create_issue", title="Will be throttled", **OPERATOR)
        [record] = (await h.audit.query()).records
    error = body(result)["error"]
    assert (result.is_error, error["code"], error["retry_after_sec"]) == (
        True,
        "RATE_LIMITED",
        15.0,
    )
    assert (record.outcome, record.error_code) == (AuditOutcome.FAILED, ErrorCode.RATE_LIMITED)
