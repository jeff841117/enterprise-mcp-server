"""透過完整 MCP 協定驗證攔截器：身分、RBAC、稽核、fail-closed、失敗形狀（全部接正式工具）。"""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from mcp.types import CallToolResult
from support import sqlite_url
from support.harness import (
    ADMIN,
    OPERATOR,
    PROBE_TITLE,
    RUNBOOK,
    VIEWER,
    body,
    running_server,
)

from enterprise_mcp.adapters.faults import FaultSpec
from enterprise_mcp.config import Settings
from enterprise_mcp.schemas import ErrorCode, SourceName, ToolName
from enterprise_mcp.schemas.audit import AuditOutcome, AuditTarget
from enterprise_mcp.security.interceptor import PolicyCoverageError
from enterprise_mcp.server import build_server

VALID_ARGS: dict[str, dict[str, Any]] = {
    "search_enterprise_context": {"query": "refund"},
    "query_operational_db": {"entity": "order"},
    "create_issue": {"title": PROBE_TITLE},
    "update_kb_page": {"page_id": RUNBOOK, "content": "step 1: check the webhook"},
    "update_order_status": {"order_id": "ORD-1010", "new_status": "shipped", "reason": "pickup"},
    "get_audit_logs": {},
}
WRITE_TOOLS = {
    "create_issue": (["issues:write"], AuditTarget.ISSUE_TRACKER),
    "update_kb_page": (["kb:write"], AuditTarget.KNOWLEDGE_BASE),
    "update_order_status": (["ops:write"], AuditTarget.OPERATIONAL_DB),
}


def _conforms(result: CallToolResult, schema: dict[str, Any]) -> None:
    """失敗回應也必須符合該工具公告的 output schema（client 不會替 is_error 的結果驗證）。"""
    assert isinstance(result, CallToolResult)
    Draft202012Validator(schema).validate(result.structured_content)


def _denial(result: CallToolResult) -> dict[str, Any]:
    data = body(result)
    assert result.is_error is True
    assert data["status"] == "failed"
    assert data["error"]["code"] == "PERMISSION_DENIED"
    return data["error"]["permission"]


# ---------- RBAC：viewer 不能寫，而且真實資料完全沒變 ----------


@pytest.mark.parametrize("tool", list(WRITE_TOOLS))
async def test_viewer_write_is_denied_audited_and_changes_nothing(
    settings: Settings, tool: str
) -> None:
    missing, target = WRITE_TOOLS[tool]
    async with running_server(settings) as h:
        before = await h.business_state()
        result = await h.call(tool, **VALID_ARGS[tool], **VIEWER)
        permission = _denial(result)
        _conforms(result, (await h.output_schemas())[tool])

        assert permission["reason"] == "INSUFFICIENT_PERMISSIONS"
        assert permission["missing_permissions"] == missing
        assert await h.business_state() == before

        [record] = (await h.audit.query()).records
        assert record.outcome is AuditOutcome.DENIED
        assert record.error_code is ErrorCode.PERMISSION_DENIED
        assert (record.actor_id, record.role, record.tool_name) == ("u-viewer-01", "viewer", tool)
        assert record.target_source is target
        assert record.request_id == body(result)["request_id"]


async def test_operator_cannot_update_orders(settings: Settings) -> None:
    async with running_server(settings) as h:
        before = await h.business_state()
        result = await h.call(
            "update_order_status", **VALID_ARGS["update_order_status"], **OPERATOR
        )
        assert _denial(result)["missing_permissions"] == ["ops:write"]
        assert await h.business_state() == before


# ---------- 身分：未知 actor、無效 role、提權 ----------


@pytest.mark.parametrize(
    ("identity", "tool", "reason", "recorded_role"),
    [
        (
            {"actor_id": "u-ghost-99", "role": "operator"},
            "create_issue",
            "UNKNOWN_ACTOR",
            "operator",
        ),
        (
            {"actor_id": "u-operator-01", "role": "superuser"},
            "create_issue",
            "INVALID_ROLE",
            "superuser",
        ),
        ({"actor_id": "u-operator-01"}, "create_issue", "INVALID_ROLE", "<missing>"),
        (
            {"actor_id": "u-operator-01", "role": "admin"},
            "update_order_status",
            "ROLE_NOT_GRANTED",
            "admin",
        ),
        (
            {"actor_id": "u-viewer-01", "role": "admin"},
            "get_audit_logs",
            "ROLE_NOT_GRANTED",
            "admin",
        ),
        (
            {"actor_id": "u-ghost-99", "role": "viewer"},
            "search_enterprise_context",
            "UNKNOWN_ACTOR",
            "viewer",
        ),
    ],
)
async def test_identity_failures_are_denied_and_audited(
    settings: Settings, identity: dict[str, str], tool: str, reason: str, recorded_role: str
) -> None:
    async with running_server(settings) as h:
        before = await h.business_state()
        result = await h.call(tool, **VALID_ARGS[tool], **identity)
        permission = _denial(result)
        _conforms(result, (await h.output_schemas())[tool])

        assert permission["reason"] == reason
        assert permission["role"] == recorded_role
        assert await h.business_state() == before
        [record] = (await h.audit.query()).records  # 讀取工具的拒絕也留痕
        assert (record.outcome, record.role, record.tool_name) == (
            AuditOutcome.DENIED,
            recorded_role,
            tool,
        )


async def test_admin_can_downscope_and_gets_only_the_lower_role(settings: Settings) -> None:
    async with running_server(settings) as h:
        args = VALID_ARGS["create_issue"]
        as_viewer = await h.call("create_issue", **args, actor_id="u-admin-01", role="viewer")
        assert _denial(as_viewer)["reason"] == "INSUFFICIENT_PERMISSIONS"

        as_operator = await h.call("create_issue", **args, actor_id="u-admin-01", role="operator")
        assert as_operator.is_error is False
        assert body(as_operator)["issue"]["reporter"] == "u-admin-01"  # 來自已驗證的身分

        records = (await h.audit.query()).records
        assert [(r.role, r.outcome) for r in records] == [
            ("viewer", AuditOutcome.DENIED),
            ("operator", AuditOutcome.SUCCESS),
        ]


# ---------- 成功寫入留下完整、已遮罩的紀錄 ----------


async def test_successful_writes_are_audited_with_sanitized_payload(settings: Settings) -> None:
    long_content = "Refund runbook. " * 40
    async with running_server(settings) as h:
        schemas = await h.output_schemas()
        calls = [
            (
                "create_issue",
                OPERATOR,
                {
                    "title": "Customer jane.doe@example.com double-charged",
                    "description": "card 4111-1111-1111-1111 charged twice",
                },
            ),
            ("update_kb_page", OPERATOR, {"page_id": RUNBOOK, "content": long_content}),
            ("update_order_status", ADMIN, VALID_ARGS["update_order_status"]),
        ]
        results = []
        for tool, who, args in calls:
            result = await h.call(tool, **args, **who)
            assert result.is_error is False, result.content
            assert body(result)["status"] == "ok"
            _conforms(result, schemas[tool])
            results.append(result)

        records = (await h.audit.query()).records
        assert [(r.tool_name, r.actor_id, r.outcome) for r in records] == [
            ("create_issue", "u-operator-01", AuditOutcome.SUCCESS),
            ("update_kb_page", "u-operator-01", AuditOutcome.SUCCESS),
            ("update_order_status", "u-admin-01", AuditOutcome.SUCCESS),
        ]
        assert [r.request_id for r in records] == [body(r)["request_id"] for r in results]
        assert all(r.latency_ms >= 0 and r.error_code is None for r in records)

        issue_payload, kb_payload, order_payload = (r.sanitized_payload for r in records)
        assert issue_payload["title"] == "Customer j***@example.com double-charged"
        assert issue_payload["description"] == "card ****1111 charged twice"
        assert "actor_id" not in issue_payload and "role" not in issue_payload
        assert kb_payload["content"]["redacted"] == "long_text"
        assert kb_payload["content"]["length"] == len(long_content)
        assert order_payload == {
            "order_id": "ORD-1010",
            "new_status": "shipped",
            "reason": "pickup",
        }

        assert (await h.audit.verify_chain()).verified


async def test_successful_reads_are_not_audited(settings: Settings) -> None:
    async with running_server(settings) as h:
        search = await h.call("search_enterprise_context", query="refund", **VIEWER)
        query = await h.call("query_operational_db", entity="customer", **VIEWER)
        assert search.is_error is False and query.is_error is False
        assert (await h.audit.query()).records == []


# ---------- get_audit_logs ----------


async def test_get_audit_logs_is_admin_only_and_access_is_itself_audited(
    settings: Settings,
) -> None:
    async with running_server(settings) as h:
        denied = await h.call("get_audit_logs", **OPERATOR)
        assert _denial(denied)["missing_permissions"] == ["audit:read"]

        allowed = await h.call("get_audit_logs", verify_chain=True, **ADMIN)
        data = body(allowed)
        assert allowed.is_error is False
        assert [r["outcome"] for r in data["records"]] == ["DENIED"]
        assert data["chain"] == {"verified": True, "checked_rows": 1, "first_broken_seq": None}

        records = (await h.audit.query()).records
        assert [(r.actor_id, r.outcome) for r in records] == [
            ("u-operator-01", AuditOutcome.DENIED),
            ("u-admin-01", AuditOutcome.SUCCESS),  # 誰看過稽核紀錄也留痕
        ]


async def test_get_audit_logs_filters_and_paginates(settings: Settings) -> None:
    async with running_server(settings) as h:
        await h.call("create_issue", title="Audit probe ticket one", **VIEWER)  # DENIED
        await h.call("create_issue", title="Audit probe ticket two", **OPERATOR)  # SUCCESS
        await h.call("update_kb_page", page_id=RUNBOOK, content="x", **VIEWER)  # DENIED
        await h.call(
            "update_order_status",
            order_id="ORD-1003",
            new_status="shipped",
            reason="illegal jump",
            **ADMIN,
        )  # FAILED (CONFLICT)

        denied = body(await h.call("get_audit_logs", outcome="DENIED", **ADMIN))
        assert [(r["tool_name"], r["actor_id"]) for r in denied["records"]] == [
            ("create_issue", "u-viewer-01"),
            ("update_kb_page", "u-viewer-01"),
        ]
        failed = body(await h.call("get_audit_logs", outcome="FAILED", **ADMIN))["records"]
        assert [(r["tool_name"], r["error_code"]) for r in failed] == [
            ("update_order_status", "CONFLICT")
        ]
        mine = body(await h.call("get_audit_logs", filter_actor_id="u-operator-01", **ADMIN))
        assert [r["outcome"] for r in mine["records"]] == ["SUCCESS"]
        kb = body(await h.call("get_audit_logs", tool_name="update_kb_page", **ADMIN))["records"]
        assert [r["outcome"] for r in kb] == ["DENIED"]

        first = body(await h.call("get_audit_logs", limit=2, **ADMIN))
        assert [r["seq"] for r in first["records"]] == [1, 2] and first["next_cursor"] == 2
        second = body(await h.call("get_audit_logs", limit=2, after_seq=2, **ADMIN))
        assert [r["seq"] for r in second["records"]] == [3, 4]

        future = body(await h.call("get_audit_logs", since="2999-01-01T00:00:00Z", **ADMIN))
        assert future["records"] == []


# ---------- 沒有政策的工具一律拒絕 ----------


async def test_unknown_tool_is_denied_and_audited(settings: Settings) -> None:
    async with running_server(settings) as h:
        result = await h.call("drop_all_tables", **ADMIN)
        assert result.is_error is True
        assert result.structured_content is None
        assert "NO_POLICY" in result.content[0].text
        [record] = (await h.audit.query()).records
        assert (record.tool_name, record.target_source, record.outcome) == (
            "drop_all_tables",
            AuditTarget.UNKNOWN,
            AuditOutcome.DENIED,
        )


async def test_server_refuses_to_start_with_an_unguarded_tool(settings: Settings) -> None:
    server = build_server(settings)

    @server.tool()
    async def debug_dump() -> str:
        """沒有登記政策的工具。"""
        return "everything"

    with pytest.raises(PolicyCoverageError, match="debug_dump"):
        await server.verify_tool_policies()


async def test_registered_tools_match_policies(settings: Settings) -> None:
    await build_server(settings).verify_tool_policies()  # 不丟例外即通過


# ---------- 授權通過之後的失敗：參數、例外、業務失敗、逾時 ----------


async def test_invalid_arguments_after_authorization(settings: Settings) -> None:
    async with running_server(settings) as h:
        result = await h.call(
            "create_issue", title="Refund", priority="URGENT-SECRET-123", **OPERATOR
        )
        data = body(result)
        assert result.is_error is True
        assert data["error"]["code"] == "INVALID_ARGUMENT"
        assert "priority" in data["error"]["message"]
        assert "URGENT-SECRET-123" not in data["error"]["message"]  # 不回傳呼叫端的值
        _conforms(result, (await h.output_schemas())["create_issue"])
        [record] = (await h.audit.query()).records
        assert (record.outcome, record.error_code) == (
            AuditOutcome.FAILED,
            ErrorCode.INVALID_ARGUMENT,
        )


async def test_handler_crash_becomes_internal_error_without_leaking(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "leak-probe-value"

    async def crash(**_: Any) -> None:
        raise RuntimeError(f"upstream rejected credentials password={secret}")

    async with running_server(settings) as h:
        monkeypatch.setattr(h.app.adapters.issue_tracker, "create_issue", crash)
        result = await h.call("create_issue", title=PROBE_TITLE, **OPERATOR)
        data = body(result)
        assert (result.is_error, data["error"]["code"], data["error"]["message"]) == (
            True,
            "INTERNAL_ERROR",
            "internal error",
        )
        assert secret not in result.content[0].text
        [record] = (await h.audit.query()).records
        assert (record.outcome, record.error_code) == (
            AuditOutcome.FAILED,
            ErrorCode.INTERNAL_ERROR,
        )
        assert secret not in str(record.sanitized_payload)


async def test_domain_failure_is_flagged_as_error_and_audited(settings: Settings) -> None:
    async with running_server(settings) as h:
        # pending → shipped 不是合法轉換：handler 回 status=failed，SDK 原本會標 is_error=False
        result = await h.call(
            "update_order_status", order_id="ORD-1003", new_status="shipped", reason="skip", **ADMIN
        )
        assert result.is_error is True
        assert body(result)["error"]["code"] == "CONFLICT"
        [record] = (await h.audit.query()).records
        assert (record.outcome, record.error_code) == (AuditOutcome.FAILED, ErrorCode.CONFLICT)


async def test_write_timeout_is_bounded_audited_and_changes_nothing(settings: Settings) -> None:
    fast = settings.model_copy(update={"write_timeout_sec": 0.3})
    kb_stuck = FaultSpec.parse("timeout:delay=10,ops=write")
    async with running_server(fast) as h:
        before = await h.business_state()
        with h.faults.override(SourceName.KNOWLEDGE_BASE, kb_stuck):
            started = time.perf_counter()
            result = await h.call("update_kb_page", page_id=RUNBOOK, content="never", **OPERATOR)
            elapsed = time.perf_counter() - started
        assert body(result)["error"]["code"] == "TIMEOUT"
        assert elapsed < 2.0  # 上游卡 10 秒，但呼叫在 0.3 秒左右就結束
        assert await h.business_state() == before
        [record] = (await h.audit.query()).records
        assert (record.outcome, record.error_code) == (AuditOutcome.FAILED, ErrorCode.TIMEOUT)


# ---------- Fail-closed：稽核庫不可用就不寫 ----------


async def test_writes_fail_closed_when_audit_store_cannot_open(
    settings: Settings, tmp_path: Path
) -> None:
    broken = settings.model_copy(
        update={"audit_database_url": sqlite_url(tmp_path)}
    )  # 路徑是資料夾
    async with running_server(broken) as h:  # 啟動不失敗：讀取工具照常服務
        before = await h.business_state()
        result = await h.call("create_issue", **VALID_ARGS["create_issue"], **OPERATOR)
        data = body(result)
        assert (result.is_error, data["error"]["code"], data["error"]["retryable"]) == (
            True,
            "AUDIT_UNAVAILABLE",
            True,
        )
        _conforms(result, (await h.output_schemas())["create_issue"])
        assert await h.business_state() == before  # 沒有執行任何變更

        read = await h.call("search_enterprise_context", query="refund", **VIEWER)
        assert read.is_error is False

    lines = broken.audit_spool_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and '"AUDIT_UNAVAILABLE"' in lines[0]


async def test_writes_fail_closed_when_audit_store_is_locked_at_runtime(
    settings: Settings,
) -> None:
    impatient = settings.model_copy(update={"audit_busy_timeout_sec": 0.2})
    audit_db = Path(impatient.audit_database_url.removeprefix("sqlite+aiosqlite:///"))
    async with running_server(impatient) as h:
        first = await h.call("create_issue", title=f"{PROBE_TITLE} first", **OPERATOR)
        assert first.is_error is False
        before = await h.business_state()

        with closing(sqlite3.connect(audit_db, isolation_level=None)) as other_process:
            other_process.execute("BEGIN IMMEDIATE")  # 另一個程序握住稽核庫的寫鎖
            blocked = await h.call("create_issue", title=f"{PROBE_TITLE} second", **OPERATOR)
            other_process.execute("ROLLBACK")

        assert body(blocked)["error"]["code"] == "AUDIT_UNAVAILABLE"
        assert await h.business_state() == before  # 第二張工單沒有建立
        records = (await h.audit.query()).records
        assert [r.outcome for r in records] == [AuditOutcome.SUCCESS]
        assert (await h.audit.verify_chain()).verified

    assert '"AUDIT_UNAVAILABLE"' in impatient.audit_spool_path.read_text(encoding="utf-8")


# ---------- 回傳型別：每支工具的失敗形狀都符合自己的 output schema ----------


@pytest.mark.parametrize("tool", [t.value for t in ToolName])
async def test_every_tool_failure_shape_matches_its_output_schema(
    settings: Settings, tool: str
) -> None:
    async with running_server(settings) as h:
        result = await h.call(tool, **VALID_ARGS[tool], actor_id="u-ghost-99", role="viewer")
        _denial(result)
        _conforms(result, (await h.output_schemas())[tool])
        wire = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        assert wire["isError"] is True
        assert wire["structuredContent"]["tool_name"] == tool
        assert CallToolResult.model_validate_json(result.model_dump_json(by_alias=True)) == result


async def test_a_secret_pasted_into_a_ticket_never_reaches_the_audit_store(
    settings: Settings, tmp_path: Path
) -> None:
    fake_key = "-".join(("sk", "x7Qz" * 6))  # 執行時才組出來，避免觸發提交時的金鑰掃描
    async with running_server(settings) as h:
        result = await h.call(
            "create_issue",
            title=f"輪替金鑰{fake_key}",
            description=f"curl -H 'Authorization: Bearer {fake_key}'",
            **OPERATOR,
        )
        assert result.is_error is False
        [record] = (await h.audit.query()).records
    assert record.sanitized_payload["title"] == "輪替金鑰[REDACTED]"
    assert "Bearer [REDACTED]" in record.sanitized_payload["description"]

    with closing(sqlite3.connect(tmp_path / "audit.db")) as raw:
        stored = raw.execute("SELECT sanitized_payload FROM audit_logs").fetchall()
    assert fake_key not in str(stored)


async def test_an_email_touching_chinese_text_never_reaches_the_audit_store(
    settings: Settings, tmp_path: Path
) -> None:
    emails = ("jane.doe@example.com", "bob@example.org")
    args = {
        "title": f"客戶信箱{emails[0]}收不到信",
        "description": f"由{emails[0]}轉給{emails[1]}處理，備用_{emails[1]}",
    }
    async with running_server(settings) as h:
        assert (await h.call("create_issue", **args, **VIEWER)).is_error is True  # 被拒絕也會留紀錄
        assert (await h.call("create_issue", **args, **OPERATOR)).is_error is False
        logs = await h.call("get_audit_logs", **ADMIN)
    records = body(logs)["records"]
    assert [r["outcome"] for r in records] == ["DENIED", "SUCCESS"]
    for record in records:
        assert record["sanitized_payload"]["title"] == "客戶信箱j***@example.com收不到信"
        assert record["sanitized_payload"]["description"] == (
            "由j***@example.com轉給b***@example.org處理，備用_b***@example.org"
        )
    assert not [e for e in emails if e in logs.content[0].text]

    with closing(sqlite3.connect(tmp_path / "audit.db")) as raw:
        stored = raw.execute("SELECT sanitized_payload FROM audit_logs").fetchall()
    assert len(stored) == 3  # 查詢稽核本身也留一筆
    assert not [e for e in emails if e in str(stored)]


async def test_an_email_with_a_fullwidth_at_sign_never_reaches_the_audit_store(
    settings: Settings, tmp_path: Path
) -> None:
    args = {
        "title": "客戶信箱jane.doe\uff20example.com收不到信",
        "description": "由jane.doe\uff20example.com轉給amy.lin@example.org處理",
    }
    async with running_server(settings) as h:
        assert (await h.call("create_issue", **args, **VIEWER)).is_error is True
        assert (await h.call("create_issue", **args, **OPERATOR)).is_error is False
        logs = await h.call("get_audit_logs", **ADMIN)
    records = body(logs)["records"]
    assert [r["outcome"] for r in records] == ["DENIED", "SUCCESS"]
    for record in records:
        assert record["sanitized_payload"]["title"] == "客戶信箱j***\uff20example.com收不到信"
        assert record["sanitized_payload"]["description"] == (
            "由j***\uff20example.com轉給a***@example.org處理"
        )

    with closing(sqlite3.connect(tmp_path / "audit.db")) as raw:
        stored = raw.execute("SELECT sanitized_payload FROM audit_logs").fetchall()
    assert len(stored) == 3
    # 只比對帳號：JSON 可能把全形符號存成跳脫字元，拿整串地址去找會永遠找不到
    for local in ("jane.doe", "amy.lin"):
        assert local not in logs.content[0].text
        assert local not in str(stored)
